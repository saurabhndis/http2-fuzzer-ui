// http2-fuzzer-core/lib/tls_fuzzer.js
const HTTP2Client = require('./http2_client');
const HTTP2Server = require('./http2_server'); // Although server-side ALPN fuzzing is more about misconfiguration

/**
 * Fuzzes TLS ALPN and version parameters for an HTTP/2 client connection.
 * @param {string} host - The target host.
 * @param {number} port - The target port.
 * @param {object} baseTlsOptions - Base TLS options for the client.
 * @returns {Promise<Array<object>>} - A list of test results.
 */
async function fuzzClientTls(host, port, baseTlsOptions = {}) {
    const results = [];

    // --- ALPN Fuzzing ---
    console.log('[TLS Fuzzing] Starting ALPN fuzzing...');
    const alpnScenarios = [
        { name: 'Correct ALPN (h2)', alpn: ['h2'], expected: 'connect' },
        { name: 'Incorrect ALPN (http/1.1)', alpn: ['http/1.1'], expected: 'fail' },
        { name: 'Mixed ALPN (h2, http/1.1)', alpn: ['h2', 'http/1.1'], expected: 'connect' },
        { name: 'Empty ALPN', alpn: [], expected: 'fail' },
        { name: 'Random ALPN', alpn: ['random-protocol'], expected: 'fail' },
        { name: 'Missing ALPN', alpn: undefined, expected: 'fail' } // ALPNProtocols not set
    ];

    for (const scenario of alpnScenarios) {
        console.log(`[TLS Fuzzing] Testing scenario: ${scenario.name}`);
        const currentTlsOptions = { ...baseTlsOptions };
        if (scenario.alpn !== undefined) {
            currentTlsOptions.ALPNProtocols = scenario.alpn;
        } else {
            delete currentTlsOptions.ALPNProtocols;
        }

        const client = new HTTP2Client(host, port, { tls: currentTlsOptions });
        let success = false;
        try {
            await client.connect();
            success = true;
        } catch (error) {
            // Expected for many negative scenarios
            // console.error(`[TLS Fuzzing] Connection failed as expected for ${scenario.name}: ${error.message}`);
        } finally {
            client.disconnect();
        }
        results.push({
            scenario: scenario.name,
            type: 'ALPN',
            attempted_alpn: scenario.alpn,
            success: success,
            expected: scenario.expected,
            outcome: success ? 'connected' : 'failed'
        });
    }

    // --- TLS Version Fuzzing ---
    console.log('[TLS Fuzzing] Starting TLS Version fuzzing...');
    const tlsVersionScenarios = [
        { name: 'TLSv1.2 only', min: 'TLSv1.2', max: 'TLSv1.2', expected: 'connect' },
        { name: 'TLSv1.3 only', min: 'TLSv1.3', max: 'TLSv1.3', expected: 'connect' },
        { name: 'Unsupported version (TLSv1.1 only)', min: 'TLSv1.1', max: 'TLSv1.1', expected: 'fail' }, // Most servers don't support HTTP/2 over 1.1
        { name: 'Negotiate (1.2 to 1.3)', min: 'TLSv1.2', max: 'TLSv1.3', expected: 'connect' }
    ];

    for (const scenario of tlsVersionScenarios) {
        console.log(`[TLS Fuzzing] Testing scenario: ${scenario.name}`);
        const currentTlsOptions = {
            ...baseTlsOptions,
            minVersion: scenario.min,
            maxVersion: scenario.max,
            ALPNProtocols: ['h2'] // Ensure correct ALPN for version tests
        };

        const client = new HTTP2Client(host, port, { tls: currentTlsOptions });
        let success = false;
        try {
            await client.connect();
            success = true;
        } catch (error) {
            // Expected for many negative scenarios
            // console.error(`[TLS Fuzzing] Connection failed as expected for ${scenario.name}: ${error.message}`);
        } finally {
            client.disconnect();
        }
        results.push({
            scenario: scenario.name,
            type: 'TLS Version',
            attempted_min_version: scenario.min,
            attempted_max_version: scenario.max,
            success: success,
            expected: scenario.expected,
            outcome: success ? 'connected' : 'failed'
        });
    }

    console.log('[TLS Fuzzing] Completed all TLS fuzzing scenarios.');
    return results;
}

module.exports = {
    fuzzClientTls
};
