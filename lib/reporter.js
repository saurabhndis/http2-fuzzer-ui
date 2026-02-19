// http2-fuzzer-core/lib/reporter.js
/**
 * Manages the collection and reporting of fuzzing results.
 */

class Reporter {
    constructor() {
        this.testCases = []; // To store individual test case results
        this.anomalies = [];
        this.crashes = [];
        this.progressLogs = []; // To store general progress messages
    }

    /**
     * Logs a general progress message.
     * @param {string} message - The progress message.
     */
    logProgress(message) {
        this.progressLogs.push({ timestamp: new Date().toISOString(), message });
        // For CLI, immediately log; for UI, this will be captured and sent.
        console.log(message);
    }

    /**
     * Adds an individual test case result.
     * @param {object} testCase - The test case result object.
     * @param {string} testCase.name - Name of the test case.
     * @param {string} testCase.category - Category of the test (e.g., 'TLS Fuzz', 'CVE Fuzz', 'General Fuzz').
     * @param {boolean} testCase.success - Whether the test itself (client-side connection, attack launch) was successful.
     * @param {string} testCase.expectedOutcome - What behavior was expected from the target (e.g., 'connect', 'fail', 'crash', 'no_response').
     * @param {string} testCase.actualOutcome - What behavior was observed from the target.
     * @param {string} [testCase.details] - Additional details about the test case.
     */
    addTestCase(testCase) {
        // Automatically determine if the outcome matches expectation
        testCase.outcomeMatchesExpected = (testCase.expectedOutcome === testCase.actualOutcome);
        this.testCases.push(testCase);
        this.logProgress(`[TEST] ${testCase.name} - Actual: ${testCase.actualOutcome}, Expected: ${testCase.expectedOutcome} (${testCase.outcomeMatchesExpected ? 'MATCH' : 'MISMATCH'})`);
    }

    /**
     * Adds an anomaly detected during fuzzing.
     * Anomaly could be an unexpected response, a long delay, etc., without a full crash.
     * @param {object} anomaly - Anomaly details.
     * @param {string} anomaly.type - Type of anomaly (e.g., 'UNEXPECTED_RESPONSE', 'TIMEOUT').
     * @param {string} anomaly.testName - Name of the test case where anomaly occurred.
     * @param {string} anomaly.description - Description of the anomaly.
     * @param {string} [anomaly.target] - Target where anomaly was observed ('client' or 'server').
     */
    addAnomaly(anomaly) {
        this.anomalies.push(anomaly);
        this.logProgress(`[ANOMALY DETECTED] ${anomaly.type} in ${anomaly.testName}: ${anomaly.description}`);
    }

    /**
     * Adds a crash detected during fuzzing.
     * @param {object} crash - Crash details.
     * @param {string} crash.type - Type of crash (e.g., 'TARGET_CRASH', 'FUZZER_CRASH').
     * @param {string} crash.testName - Name of the test case where crash occurred.
     * @param {Error} crash.error - The error object.
     * @param {string} [crash.target] - Target that crashed ('client' or 'server').
     */
    addCrash(crash) {
        this.crashes.push(crash);
        this.logProgress(`[CRASH DETECTED] ${crash.type} in ${crash.testName}: ${crash.error.message}`);
    }

    /**
     * Generates a summary report of all collected test cases, anomalies, and crashes.
     * @returns {object} A structured report object.
     */
    generateReport() {
        const totalTests = this.testCases.length;
        const matchingTests = this.testCases.filter(tc => tc.outcomeMatchesExpected).length;
        const mismatchingTests = totalTests - matchingTests;

        this.logProgress('\n--- Fuzzing Report ---');
        this.logProgress(`Total Test Cases Run: ${totalTests}`);
        this.logProgress(`Outcomes Matching Expected: ${matchingTests}`);
        this.logProgress(`Outcomes Mismatching Expected: ${mismatchingTests}`);
        this.logProgress(`Anomalies Detected: ${this.anomalies.length}`);
        this.logProgress(`Crashes Detected: ${this.crashes.length}`);
        this.logProgress('----------------------\n');

        return {
            summary: {
                totalTestCases: totalTests,
                outcomesMatchingExpected: matchingTests,
                outcomesMismatchingExpected: mismatchingTests,
                anomaliesDetected: this.anomalies.length,
                crashesDetected: this.crashes.length
            },
            testCases: this.testCases,
            anomalies: this.anomalies,
            crashes: this.crashes,
            progressLogs: this.progressLogs
        };
    }

    /**
     * Clears all collected results, anomalies, and crashes.
     */
    clear() {
        this.testCases = [];
        this.anomalies = [];
        this.crashes = [];
        this.progressLogs = [];
    }
}

module.exports = Reporter;
