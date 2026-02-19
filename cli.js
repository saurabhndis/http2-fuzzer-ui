// http2-fuzzer-core/cli.js
const yargs = require('yargs/yargs');
const { hideBin } = require('yargs/helpers');

// Import core modules
const HTTP2Server = require('./lib/http2_server');
const HTTP2Client = require('./lib/http2_client');
const { fuzzClientTls } = require('./lib/tls_fuzzer');
const { rapidResetAttack, continuationFlood, settingsFlood, pingFlood, emptyFramesFlood, ignoreMaxConcurrentStreams, erraticWindowUpdate, protocolViolation, hpackBomb, invalidHeader, invalidFrameSize, paddingFuzz, priorityFuzz, flowControlFuzz } = require('./lib/cve_scenarios');
const Reporter = require('./lib/reporter');
const { testTcpConnection, testHttpsConnection } = require('./lib/network_utils');

// Import frame generation and fuzzing modules
const { createSettingsFrame, createPingFrame, FrameType } = require('./lib/frame_generator');
const { applyRandomMutation } = require('./lib/fuzz_mutator');


/**
 * Runs a fuzzing campaign against a target host and port.
 * @param {string} targetHost - The target host to fuzz.
 * @param {number} targetPort - The target port.
 * @param {object} options - Fuzzing options.
 * @param {Reporter} [externalReporter] - An optional external Reporter instance (for UI).
 * @returns {Promise<object>} The final report.
 */
async function runFuzzingCampaign(targetHost, targetPort, options, externalReporter) {
    const reporter = externalReporter || new Reporter();
    const outputJson = options.outputJson || false; // Check for --output-json flag

    // Custom logger for HTTP2Client/Server/network_utils
    const customLogger = {
        log: (message) => output('progress', message),
        warn: (message) => output('progress', `[WARNING] ${message}`),
        error: (message) => output('progress', `[ERROR] ${message}`)
    };


    // Override reporter methods to output JSON if outputJson is true
    const output = (type, data) => {
        if (outputJson) {
            process.stdout.write(JSON.stringify({ type, data }) + '\n');
        } else {
            // Default CLI console logging
            if (type === 'progress') console.log(data);
            else if (type === 'testCase') console.log(`[TEST] ${data.name} - Actual: ${data.actualOutcome}, Expected: ${data.expectedOutcome} (${data.outcomeMatchesExpected ? 'MATCH' : 'MISMATCH'})`);
            else if (type === 'anomaly') console.warn(`[ANOMALY] ${data.type} in ${data.testName}: ${data.description}`);
            else if (type === 'crash') console.error(`[CRASH] ${data.type} in ${data.testName}: ${data.error_message || data.error}`);
            else console.log(JSON.stringify({ type, data })); // Fallback for unhandled types
        }
    };

    // Override reporter methods to use our custom output function
    reporter.logProgress = (message) => output('progress', message);
    reporter.addTestCase = (testCase) => {
        testCase.outcomeMatchesExpected = (testCase.expectedOutcome === testCase.actualOutcome); // Ensure this is set
        reporter.testCases.push(testCase); // Still push to internal array
        output('testCase', testCase);
    };
    reporter.addAnomaly = (anomaly) => {
        reporter.anomalies.push(anomaly);
        output('anomaly', anomaly);
    };
    reporter.addCrash = (crash) => {
        reporter.crashes.push(crash);
        output('crash', crash);
    };

    reporter.logProgress(`\n--- Starting Fuzzing Campaign against ${targetHost}:${targetPort} (${options.useTls ? 'TLS' : 'cleartext'}) ---`);

    // --- Ping Tests ---
    if (options.runPingTest) {
        reporter.logProgress('\nRunning Ping Tests...');
        const pingTimeout = 5000; // 5 seconds timeout for ping tests

        // TCP Ping
        const tcpPingTestName = 'TCP Connection Ping';
        let tcpConnected = false;
        try {
            tcpConnected = await testTcpConnection(targetHost, targetPort, pingTimeout);
            reporter.addTestCase({
                name: tcpPingTestName,
                category: 'Ping Test',
                success: tcpConnected,
                expectedOutcome: 'CONNECTED',
                actualOutcome: tcpConnected ? 'CONNECTED' : 'FAILED_CONNECTION',
                details: `Attempted TCP connection to ${targetHost}:${targetPort} with ${pingTimeout}ms timeout.`
            });
        } catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: tcpPingTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message
            });
        }

        // HTTPS Ping
        if (options.useTls) {
            const httpsPingTestName = 'HTTPS (TLS with ALPN h2) Ping';
            let httpsConnected = false;
            try {
                httpsConnected = await testHttpsConnection(targetHost, targetPort, pingTimeout);
                reporter.addTestCase({
                    name: httpsPingTestName,
                    category: 'Ping Test',
                    success: httpsConnected,
                    expectedOutcome: 'CONNECTED',
                    actualOutcome: httpsConnected ? 'CONNECTED' : 'FAILED_CONNECTION',
                    details: `Attempted HTTPS connection to ${targetHost}:${targetPort} with ALPN h2 and ${pingTimeout}ms timeout.`
                });
            } catch (e) {
                reporter.addCrash({
                    type: 'FUZZER_CRASH',
                    testName: httpsPingTestName,
                    error: e,
                    target: 'fuzzer-client',
                    error_message: e.message
                });
            }
        }
    }


    // --- TLS Fuzzing ---
    if (options.runTlsFuzz && options.useTls) {
        reporter.logProgress('\nRunning TLS Fuzzing...');
        // Pass the custom logger to fuzzClientTls
        const tlsResults = await fuzzClientTls(targetHost, targetPort, { rejectUnauthorized: false }, customLogger);
        tlsResults.forEach(r => {
            const testName = r.scenario;
            const expectedOutcome = r.expected === 'connect' ? 'CONNECTED' : 'FAILED_CONNECTION';
            const actualOutcome = r.success ? 'CONNECTED' : 'FAILED_CONNECTION';

            reporter.addTestCase({
                name: testName,
                category: 'TLS Fuzz',
                success: r.success, // Client-side success of establishing TLS
                expectedOutcome: expectedOutcome,
                actualOutcome: actualOutcome,
                details: `ALPN: ${r.attempted_alpn}, Versions: ${r.attempted_min_version}-${r.attempted_max_version}`
            });

            if (!r.success && r.expected === 'connect') {
                reporter.addAnomaly({
                    type: 'UNEXPECTED_TLS_FAILURE',
                    testName: testName,
                    description: `TLS connection failed unexpectedly.`
                });
            } else if (r.success && r.expected === 'fail') {
                reporter.addAnomaly({
                    type: 'UNEXPECTED_TLS_SUCCESS',
                    testName: testName,
                    description: `TLS connection succeeded unexpectedly.`
                });
            }
        });
    }

    // --- CVE Scenarios ---
    if (options.runCveFuzz) {
        reporter.logProgress('\nRunning CVE Scenarios...');
        // Rapid Reset
        const rapidResetTestName = 'Rapid Reset Attack';
        try {
            reporter.logProgress(`\nRunning ${rapidResetTestName}...`);
            // Pass the custom logger to rapidResetAttack
            const rapidResetSuccess = await rapidResetAttack(targetHost, targetPort, options.rapidResetCount, options.useTls, { rejectUnauthorized: false });
            
            reporter.addTestCase({
                name: rapidResetTestName,
                category: 'CVE Fuzz',
                success: rapidResetSuccess, // Client-side success of launching attack
                expectedOutcome: 'TARGET_BEHAVIOR_AFFECTED', // Expect target to be affected (crash/slowdown)
                actualOutcome: 'UNKNOWN (Requires target monitoring)', // Cannot confirm impact from client-side only
                details: `Sent ${options.rapidResetCount} RST_STREAM frames.`
            });

            if (!rapidResetSuccess) {
                reporter.addAnomaly({
                    type: 'CVE_ATTACK_FAILED_CLIENT_SIDE',
                    testName: rapidResetTestName,
                    description: 'The Rapid Reset Attack did not complete successfully from the client perspective.'
                });
            }
        } catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: rapidResetTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message // Include error message
            });
            reporter.logProgress(`[ERROR] ${rapidResetTestName} failed: ${e.message}`);
        }

        // Continuation Flood
        const continuationFloodTestName = 'CONTINUATION Flood';
        try {
            reporter.logProgress(`\nRunning ${continuationFloodTestName}...`);
            // Pass the custom logger to continuationFlood
            const continuationFloodSuccess = await continuationFlood(targetHost, targetPort, options.continuationCount, options.useTls, { rejectUnauthorized: false });
            
            reporter.addTestCase({
                name: continuationFloodTestName,
                category: 'CVE Fuzz',
                success: continuationFloodSuccess, // Client-side success of launching attack
                expectedOutcome: 'TARGET_BEHAVIOR_AFFECTED', // Expect target to be affected (crash/slowdown)
                actualOutcome: 'UNKNOWN (Requires target monitoring)', // Cannot confirm impact from client-side only
                details: `Sent ${options.continuationCount} CONTINUATION frames.`
            });

            if (!continuationFloodSuccess) {
                reporter.addAnomaly({
                    type: 'CVE_ATTACK_FAILED_CLIENT_SIDE',
                    testName: continuationFloodTestName,
                    description: 'The CONTINUATION Flood did not complete successfully from the client perspective.'
                });
            }
        } catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: continuationFloodTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message // Include error message
            });
            reporter.logProgress(`[ERROR] ${continuationFloodTestName} failed: ${e.message}`);
        }

        // SETTINGS Flood
        const settingsFloodTestName = 'SETTINGS Flood';
        try {
            reporter.logProgress(`\nRunning ${settingsFloodTestName}...`);
            const settingsFloodSuccess = await settingsFlood(targetHost, targetPort, options.settingsFloodCount, options.useTls, { rejectUnauthorized: false });
            
            reporter.addTestCase({
                name: settingsFloodTestName,
                category: 'CVE Fuzz',
                success: settingsFloodSuccess,
                expectedOutcome: 'TARGET_BEHAVIOR_AFFECTED',
                actualOutcome: 'UNKNOWN (Requires target monitoring)',
                details: `Sent ${options.settingsFloodCount} SETTINGS frames.`
            });

            if (!settingsFloodSuccess) {
                reporter.addAnomaly({
                    type: 'CVE_ATTACK_FAILED_CLIENT_SIDE',
                    testName: settingsFloodTestName,
                    description: 'The SETTINGS Flood did not complete successfully from the client perspective.'
                });
            }
        } catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: settingsFloodTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message
            });
            reporter.logProgress(`[ERROR] ${settingsFloodTestName} failed: ${e.message}`);
        }

        // PING Flood
        const pingFloodTestName = 'PING Flood';
        try {
            reporter.logProgress(`\nRunning ${pingFloodTestName}...`);
            const pingFloodSuccess = await pingFlood(targetHost, targetPort, options.pingFloodCount, options.useTls, { rejectUnauthorized: false });
            
            reporter.addTestCase({
                name: pingFloodTestName,
                category: 'CVE Fuzz',
                success: pingFloodSuccess,
                expectedOutcome: 'TARGET_BEHAVIOR_AFFECTED',
                actualOutcome: 'UNKNOWN (Requires target monitoring)',
                details: `Sent ${options.pingFloodCount} PING frames.`
            });

            if (!pingFloodSuccess) {
                reporter.addAnomaly({
                    type: 'CVE_ATTACK_FAILED_CLIENT_SIDE',
                    testName: pingFloodTestName,
                    description: 'The PING Flood did not complete successfully from the client perspective.'
                });
            }
        }
        catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: pingFloodTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message
            });
            reporter.logProgress(`[ERROR] ${pingFloodTestName} failed: ${e.message}`);
        }

        // Empty Frames Flood
        const emptyFramesFloodTestName = 'Empty Frames Flood';
        try {
            reporter.logProgress(`\nRunning ${emptyFramesFloodTestName}...`);
            const emptyFramesFloodSuccess = await emptyFramesFlood(targetHost, targetPort, options.emptyFramesFloodCount, options.useTls, { rejectUnauthorized: false });

            reporter.addTestCase({
                name: emptyFramesFloodTestName,
                category: 'CVE Fuzz',
                success: emptyFramesFloodSuccess,
                expectedOutcome: 'TARGET_BEHAVIOR_AFFECTED',
                actualOutcome: 'UNKNOWN (Requires target monitoring)',
                details: `Sent ${options.emptyFramesFloodCount} empty DATA frames.`
            });

            if (!emptyFramesFloodSuccess) {
                reporter.addAnomaly({
                    type: 'CVE_ATTACK_FAILED_CLIENT_SIDE',
                    testName: emptyFramesFloodTestName,
                    description: 'The Empty Frames Flood did not complete successfully from the client perspective.'
                });
            }
        }
        catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: emptyFramesFloodTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message
            });
            reporter.logProgress(`[ERROR] ${emptyFramesFloodTestName} failed: ${e.message}`);
        }

        // Ignore Max Concurrent Streams
        const ignoreMaxConcurrentStreamsTestName = 'Ignore Max Concurrent Streams';
        try {
            reporter.logProgress(`\nRunning ${ignoreMaxConcurrentStreamsTestName}...`);
            const ignoreMaxConcurrentStreamsSuccess = await ignoreMaxConcurrentStreams(targetHost, targetPort, options.useTls, { rejectUnauthorized: false });

            reporter.addTestCase({
                name: ignoreMaxConcurrentStreamsTestName,
                category: 'CVE Fuzz',
                success: ignoreMaxConcurrentStreamsSuccess,
                expectedOutcome: 'TARGET_BEHAVIOR_AFFECTED',
                actualOutcome: 'UNKNOWN (Requires target monitoring)',
                details: `Tried to open more streams than the server allows.`
            });

            if (!ignoreMaxConcurrentStreamsSuccess) {
                reporter.addAnomaly({
                    type: 'CVE_ATTACK_FAILED_CLIENT_SIDE',
                    testName: ignoreMaxConcurrentStreamsTestName,
                    description: 'The Ignore Max Concurrent Streams attack did not complete successfully from the client perspective.'
                });
            }
        }
        catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: ignoreMaxConcurrentStreamsTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message
            });
            reporter.logProgress(`[ERROR] ${ignoreMaxConcurrentStreamsTestName} failed: ${e.message}`);
        }

        // Erratic WINDOW_UPDATE
        const erraticWindowUpdateTestName = 'Erratic WINDOW_UPDATE';
        try {
            reporter.logProgress(`\nRunning ${erraticWindowUpdateTestName}...`);
            const erraticWindowUpdateSuccess = await erraticWindowUpdate(targetHost, targetPort, options.useTls, { rejectUnauthorized: false });

            reporter.addTestCase({
                name: erraticWindowUpdateTestName,
                category: 'CVE Fuzz',
                success: erraticWindowUpdateSuccess,
                expectedOutcome: 'TARGET_BEHAVIOR_AFFECTED',
                actualOutcome: 'UNKNOWN (Requires target monitoring)',
                details: `Sent various erratic WINDOW_UPDATE frames.`
            });

            if (!erraticWindowUpdateSuccess) {
                reporter.addAnomaly({
                    type: 'CVE_ATTACK_FAILED_CLIENT_SIDE',
                    testName: erraticWindowUpdateTestName,
                    description: 'The Erratic WINDOW_UPDATE attack did not complete successfully from the client perspective.'
                });
            }
        }
        catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: erraticWindowUpdateTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message
            });
            reporter.logProgress(`[ERROR] ${erraticWindowUpdateTestName} failed: ${e.message}`);
        }

        // Protocol Violation
        const protocolViolationTestName = 'Protocol Violation';
        try {
            reporter.logProgress(`\nRunning ${protocolViolationTestName}...`);
            const protocolViolationSuccess = await protocolViolation(targetHost, targetPort, options.useTls, { rejectUnauthorized: false });

            reporter.addTestCase({
                name: protocolViolationTestName,
                category: 'CVE Fuzz',
                success: protocolViolationSuccess,
                expectedOutcome: 'TARGET_BEHAVIOR_AFFECTED',
                actualOutcome: 'UNKNOWN (Requires target monitoring)',
                details: `Sent various frames that violate the HTTP/2 protocol.`
            });

            if (!protocolViolationSuccess) {
                reporter.addAnomaly({
                    type: 'CVE_ATTACK_FAILED_CLIENT_SIDE',
                    testName: protocolViolationTestName,
                    description: 'The Protocol Violation attack did not complete successfully from the client perspective.'
                });
            }
        }
        catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: protocolViolationTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message
            });
            reporter.logProgress(`[ERROR] ${protocolViolationTestName} failed: ${e.message}`);
        }

        // HPACK Bomb
        const hpackBombTestName = 'HPACK Bomb';
        try {
            reporter.logProgress(`\nRunning ${hpackBombTestName}...`);
            const hpackBombSuccess = await hpackBomb(targetHost, targetPort, options.useTls, { rejectUnauthorized: false });

            reporter.addTestCase({
                name: hpackBombTestName,
                category: 'CVE Fuzz',
                success: hpackBombSuccess,
                expectedOutcome: 'TARGET_BEHAVIOR_AFFECTED',
                actualOutcome: 'UNKNOWN (Requires target monitoring)',
                details: `Sent a HEADERS frame with a large number of unique headers.`
            });

            if (!hpackBombSuccess) {
                reporter.addAnomaly({
                    type: 'CVE_ATTACK_FAILED_CLIENT_SIDE',
                    testName: hpackBombTestName,
                    description: 'The HPACK Bomb attack did not complete successfully from the client perspective.'
                });
            }
        }
        catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: hpackBombTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message
            });
            reporter.logProgress(`[ERROR] ${hpackBombTestName} failed: ${e.message}`);
        }

        // Invalid Header
        const invalidHeaderTestName = 'Invalid Header';
        try {
            reporter.logProgress(`\nRunning ${invalidHeaderTestName}...`);
            const invalidHeaderSuccess = await invalidHeader(targetHost, targetPort, options.useTls, { rejectUnauthorized: false });

            reporter.addTestCase({
                name: invalidHeaderTestName,
                category: 'CVE Fuzz',
                success: invalidHeaderSuccess,
                expectedOutcome: 'TARGET_BEHAVIOR_AFFECTED',
                actualOutcome: 'UNKNOWN (Requires target monitoring)',
                details: `Sent various invalid headers.`
            });

            if (!invalidHeaderSuccess) {
                reporter.addAnomaly({
                    type: 'CVE_ATTACK_FAILED_CLIENT_SIDE',
                    testName: invalidHeaderTestName,
                    description: 'The Invalid Header attack did not complete successfully from the client perspective.'
                });
            }
        }
        catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: invalidHeaderTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message
            });
            reporter.logProgress(`[ERROR] ${invalidHeaderTestName} failed: ${e.message}`);
        }

        // Invalid Frame Size
        const invalidFrameSizeTestName = 'Invalid Frame Size';
        try {
            reporter.logProgress(`\nRunning ${invalidFrameSizeTestName}...`);
            const invalidFrameSizeSuccess = await invalidFrameSize(targetHost, targetPort, options.useTls, { rejectUnauthorized: false });

            reporter.addTestCase({
                name: invalidFrameSizeTestName,
                category: 'CVE Fuzz',
                success: invalidFrameSizeSuccess,
                expectedOutcome: 'TARGET_BEHAVIOR_AFFECTED',
                actualOutcome: 'UNKNOWN (Requires target monitoring)',
                details: `Sent frames with invalid sizes.`
            });

            if (!invalidFrameSizeSuccess) {
                reporter.addAnomaly({
                    type: 'CVE_ATTACK_FAILED_CLIENT_SIDE',
                    testName: invalidFrameSizeTestName,
                    description: 'The Invalid Frame Size attack did not complete successfully from the client perspective.'
                });
            }
        }
        catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: invalidFrameSizeTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message
            });
            reporter.logProgress(`[ERROR] ${invalidFrameSizeTestName} failed: ${e.message}`);
        }

        // Padding Fuzz
        const paddingFuzzTestName = 'Padding Fuzz';
        try {
            reporter.logProgress(`\nRunning ${paddingFuzzTestName}...`);
            const paddingFuzzSuccess = await paddingFuzz(targetHost, targetPort, options.useTls, { rejectUnauthorized: false });

            reporter.addTestCase({
                name: paddingFuzzTestName,
                category: 'CVE Fuzz',
                success: paddingFuzzSuccess,
                expectedOutcome: 'TARGET_BEHAVIOR_AFFECTED',
                actualOutcome: 'UNKNOWN (Requires target monitoring)',
                details: `Sent frames with invalid padding.`
            });

            if (!paddingFuzzSuccess) {
                reporter.addAnomaly({
                    type: 'CVE_ATTACK_FAILED_CLIENT_SIDE',
                    testName: paddingFuzzTestName,
                    description: 'The Padding Fuzz attack did not complete successfully from the client perspective.'
                });
            }
        }
        catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: paddingFuzzTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message
            });
            reporter.logProgress(`[ERROR] ${paddingFuzzTestName} failed: ${e.message}`);
        }

        // Priority Fuzz
        const priorityFuzzTestName = 'Priority Fuzz';
        try {
            reporter.logProgress(`\nRunning ${priorityFuzzTestName}...`);
            const priorityFuzzSuccess = await priorityFuzz(targetHost, targetPort, options.useTls, { rejectUnauthorized: false });

            reporter.addTestCase({
                name: priorityFuzzTestName,
                category: 'CVE Fuzz',
                success: priorityFuzzSuccess,
                expectedOutcome: 'TARGET_BEHAVIOR_AFFECTED',
                actualOutcome: 'UNKNOWN (Requires target monitoring)',
                details: `Sent PRIORITY frames with invalid priority information.`
            });

            if (!priorityFuzzSuccess) {
                reporter.addAnomaly({
                    type: 'CVE_ATTACK_FAILED_CLIENT_SIDE',
                    testName: priorityFuzzTestName,
                    description: 'The Priority Fuzz attack did not complete successfully from the client perspective.'
                });
            }
        }
        catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: priorityFuzzTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message
            });
            reporter.logProgress(`[ERROR] ${priorityFuzzTestName} failed: ${e.message}`);
        }

        // Flow Control Fuzz
        const flowControlFuzzTestName = 'Flow Control Fuzz';
        try {
            reporter.logProgress(`\nRunning ${flowControlFuzzTestName}...`);
            const flowControlFuzzSuccess = await flowControlFuzz(targetHost, targetPort, options.useTls, { rejectUnauthorized: false });
            
            reporter.addTestCase({
                name: flowControlFuzzTestName,
                category: 'CVE Fuzz',
                success: flowControlFuzzSuccess,
                expectedOutcome: 'TARGET_BEHAVIOR_AFFECTED',
                actualOutcome: 'UNKNOWN (Requires target monitoring)',
                details: `Attempted to violate flow control.`
            });

            if (!flowControlFuzzSuccess) {
                reporter.addAnomaly({
                    type: 'CVE_ATTACK_FAILED_CLIENT_SIDE',
                    testName: flowControlFuzzTestName,
                    description: 'The Flow Control Fuzz attack did not complete successfully from the client perspective.'
                });
            }
        }
        catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: flowControlFuzzTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message
            });
            reporter.logProgress(`[ERROR] ${flowControlFuzzTestName} failed: ${e.message}`);
        }
    }

    // --- General Frame Fuzzing ---
    if (options.runGeneralFuzz) {
        const generalFuzzTestName = 'Random Frame Mutation Fuzzing';
        reporter.logProgress(`\nRunning ${generalFuzzTestName}...`);
        // Pass the custom logger to HTTP2Client
        const client = new HTTP2Client(targetHost, targetPort, { rawFuzzingMode: true, useTls: options.useTls, tls: { rejectUnauthorized: false } });
        let fuzzingSuccess = true;
        try {
            await client.connect();
            const socket = client.socket;
            if (!socket) {
                throw new Error('Could not get raw TLS socket for general fuzzing.');
            }

            // Send connection preface
            const prefaceSettings = createSettingsFrame([], 0, 0);
            socket.write(prefaceSettings);

            for (let i = 0; i < options.generalFuzzCount; i++) {
                const testCaseName = `${generalFuzzTestName} - Frame ${i + 1}`;
                let currentClientSuccess = true;
                try {
                    // Generate a valid frame (e.g., PING) and then mutate it
                    const pingData = Buffer.from('12345678'); // 8 bytes opaque data
                    let frame = createPingFrame(pingData);
                    frame = applyRandomMutation(frame);

                    reporter.logProgress(`Sending fuzzed frame ${i + 1}/${options.generalFuzzCount}...`);
                    socket.write(frame);
                    // In a real scenario, you'd read responses here to detect crashes/anomalies
                    // For now, assume success if no write error, expected outcome: no crash
                    await new Promise(resolve => setTimeout(resolve, 10)); // Small delay
                } catch (e) {
                    reporter.addCrash({
                        type: 'CLIENT_WRITE_ERROR',
                        testName: testCaseName,
                        error: e,
                        target: 'fuzzer-client',
                        error_message: e.message // Include error message
                    });
                    reporter.logProgress(`[ERROR] ${testCaseName} experienced client error: ${e.message}`);
                    currentClientSuccess = false;
                    fuzzingSuccess = false; // Mark overall fuzzing as failed
                }

                reporter.addTestCase({
                    name: testCaseName,
                    category: 'General Fuzz',
                    success: currentClientSuccess, // Client-side-success of sending frame
                    expectedOutcome: 'TARGET_STABLE', // Expect target to remain stable
                    actualOutcome: currentClientSuccess ? 'UNKNOWN (Requires target monitoring)' : 'CLIENT_ERROR_DURING_SEND',
                    details: `Fuzzed PING frame sent.`
                });
            }
        } catch (e) {
            reporter.addCrash({
                type: 'FUZZER_CRASH',
                testName: generalFuzzTestName,
                error: e,
                target: 'fuzzer-client',
                error_message: e.message // Include error message
            });
            reporter.logProgress(`[ERROR] ${generalFuzzTestName} experienced an overall error: ${e.message}`);
            fuzzingSuccess = false;
        } finally {
            client.disconnect();
        }
    }

    const finalReport = reporter.generateReport();
    reporter.logProgress('\n--- Fuzzing Campaign Finished ---');

    // Output the final report as JSON for the UI
    output('report', finalReport);
    return finalReport;
}

// Check if cli.js is run directly or imported as a module
if (require.main === module) {
    yargs(hideBin(process.argv))
        .command(
            'server [port]',
            'Starts a simple HTTP/2 fuzzer server for testing clients.',
            (yargs) => {
                return yargs
                    .positional('port', {
                        describe: 'Port to listen on',
                        default: 8443,
                        type: 'number'
                    })
                    .option('no-tls', {
                        type: 'boolean',
                        default: false,
                        description: 'Use cleartext HTTP/2 (h2c) instead of TLS.'
                    });
            },
            async (argv) => {
                // Pass customLogger to HTTP2Server
                const server = new HTTP2Server(argv.port, { useTls: !argv.noTls }, { log: console.log, error: console.error });
                console.log(`Starting HTTP/2 fuzzer server on port ${argv.port}...`);
                await server.start();
                // Keep server running indefinitely
                console.log('Server running. Press Ctrl+C to stop.');
                process.on('SIGINT', async () => {
                    console.log('\nStopping server...');
                    await server.stop();
                    process.exit(0);
                });
                process.on('SIGTERM', async () => {
                    console.log('\nStopping server...');
                    await server.stop();
                    process.exit(0);
                });
            }
        )
        .command(
            'client <host> [port]',
            'Runs HTTP/2 fuzzing campaigns against a target server.',
            (yargs) => {
                return yargs
                    .positional('host', {
                        describe: 'Target host to fuzz (e.g., localhost, example.com)',
                        type: 'string'
                    })
                    .positional('port', {
                        describe: 'Target port to connect to',
                        default: 8443,
                        type: 'number'
                    })
                    .option('ping-test', { // New option
                        alias: 'p',
                        type: 'boolean',
                        default: false,
                        description: 'Run basic TCP and HTTPS (ALPN h2) connectivity tests.'
                    })
                    .option('tls-fuzz', {
                        alias: 't',
                        type: 'boolean',
                        default: false,
                        description: 'Run TLS/ALPN fuzzing scenarios.'
                    })
                    .option('cve-fuzz', {
                        alias: 'c',
                        type: 'boolean',
                        default: true,
                        description: 'Run known HTTP/2 CVE fuzzing scenarios (e.g., Rapid Reset, Continuation Flood).'
                    })
                    .option('general-fuzz', {
                        alias: 'g',
                        type: 'boolean',
                        default: false,
                        description: 'Run general HTTP/2 frame mutation fuzzing.'
                    })
                    .option('rapid-reset-count', {
                        type: 'number',
                        default: 1000,
                        description: 'Number of RST_STREAM frames for Rapid Reset Attack.'
                    })
                    .option('continuation-count', {
                        type: 'number',
                        default: 100,
                        description: 'Number of CONTINUATION frames for Continuation Flood.'
                    })
                    .option('general-fuzz-count', {
                        type: 'number',
                        default: 100,
                        description: 'Number of fuzzed frames to send in general fuzzing.'
                    })
                    .option('settings-flood-count', {
                        type: 'number',
                        default: 1000,
                        description: 'Number of SETTINGS frames for SETTINGS Flood.'
                    })
                    .option('ping-flood-count', {
                        type: 'number',
                        default: 1000,
                        description: 'Number of PING frames for PING Flood.'
                    })
                    .option('empty-frames-flood-count', {
                        type: 'number',
                        default: 1000,
                        description: 'Number of empty DATA frames for Empty Frames Flood.'
                    })
                    .option('no-tls', {
                        type: 'boolean',
                        default: false,
                        description: 'Use cleartext HTTP/2 (h2c) instead of TLS.'
                    })
                    .option('output-json', {
                        type: 'boolean',
                        hidden: true, // Hide this from help output for regular CLI users
                        default: false,
                        description: 'Output results as JSON for UI integration.'
                    })
                    .check((argv) => {
                        if (!argv.pingTest && !argv.tlsFuzz && !argv.cveFuzz && !argv.generalFuzz) {
                            throw new Error('At least one fuzzing type (--ping-test, --tls-fuzz, --cve-fuzz, or --general-fuzz) must be specified.');
                        }
                        return true;
                    });
            },
            async (argv) => {
                await runFuzzingCampaign(argv.host, argv.port, {
                    runPingTest: argv.pingTest, // New option
                    runTlsFuzz: argv.tlsFuzz,
                    runCveFuzz: argv.cveFuzz,
                    runGeneralFuzz: argv.generalFuzz,
                    rapidResetCount: argv.rapidResetCount,
                    continuationCount: argv.continuationCount,
                    generalFuzzCount: argv.generalFuzzCount,
                    settingsFloodCount: argv.settingsFloodCount,
                    pingFloodCount: argv.pingFloodCount,
                    emptyFramesFloodCount: argv.emptyFramesFloodCount,
                    useTls: !argv.noTls,
                    outputJson: argv.outputJson
                });
            }
        )
        .demandCommand(1, 'You need to specify a command (server or client).')
        .help()
        .argv;
}

module.exports = { runFuzzingCampaign, HTTP2Server, Reporter };
