// HTTP/2 Fuzzer — Scenario Definitions
// All test scenarios organized by category, matching the http2-fuzzer-core test suite.

const categories = {
  'Ping Test':       'Connectivity Probes',
  'TLS Fuzz: ALPN':  'ALPN Protocol Negotiation',
  'TLS Fuzz: Version': 'TLS Version Negotiation',
  'CVE Fuzz':        'Known CVE Exploits',
  'General Fuzz':    'Frame Mutation Fuzzing',
};

const scenarios = {
  'Ping Test': [
    {
      name: 'TCP Connection Ping',
      category: 'Ping Test',
      description: 'Basic TCP connectivity test to the target host and port.',
      expected: 'CONNECTED',
      side: 'client',
      tag: 'TCP',
    },
    {
      name: 'HTTPS (TLS with ALPN h2) Ping',
      category: 'Ping Test',
      description: 'TLS connection test with ALPN h2 negotiation to verify HTTP/2 support.',
      expected: 'CONNECTED',
      side: 'client',
      tag: 'TLS',
    },
  ],
  'TLS Fuzz: ALPN': [
    {
      name: 'Correct ALPN (h2)',
      category: 'TLS Fuzz: ALPN',
      description: 'Connect with the correct h2 ALPN protocol. Should succeed.',
      expected: 'CONNECTED',
      side: 'client',
      tag: 'ALPN',
    },
    {
      name: 'Incorrect ALPN (http/1.1)',
      category: 'TLS Fuzz: ALPN',
      description: 'Connect with HTTP/1.1 only ALPN. Should fail — server requires h2.',
      expected: 'FAILED_CONNECTION',
      side: 'client',
      tag: 'ALPN',
    },
    {
      name: 'Mixed ALPN (h2, http/1.1)',
      category: 'TLS Fuzz: ALPN',
      description: 'Connect with both h2 and http/1.1 ALPN protocols. Should succeed via h2.',
      expected: 'CONNECTED',
      side: 'client',
      tag: 'ALPN',
    },
    {
      name: 'Empty ALPN',
      category: 'TLS Fuzz: ALPN',
      description: 'Connect with an empty ALPN protocols list. Should fail.',
      expected: 'FAILED_CONNECTION',
      side: 'client',
      tag: 'ALPN',
    },
    {
      name: 'Random ALPN',
      category: 'TLS Fuzz: ALPN',
      description: 'Connect with a random/unknown ALPN protocol string. Should fail.',
      expected: 'FAILED_CONNECTION',
      side: 'client',
      tag: 'ALPN',
    },
    {
      name: 'Missing ALPN',
      category: 'TLS Fuzz: ALPN',
      description: 'Connect without the ALPN extension at all. Should fail for HTTP/2.',
      expected: 'FAILED_CONNECTION',
      side: 'client',
      tag: 'ALPN',
    },
  ],
  'TLS Fuzz: Version': [
    {
      name: 'TLSv1.2 only',
      category: 'TLS Fuzz: Version',
      description: 'Force TLS version 1.2 only. Should succeed — HTTP/2 requires TLS 1.2+.',
      expected: 'CONNECTED',
      side: 'client',
      tag: 'VER',
    },
    {
      name: 'TLSv1.3 only',
      category: 'TLS Fuzz: Version',
      description: 'Force TLS version 1.3 only. Should succeed if server supports it.',
      expected: 'CONNECTED',
      side: 'client',
      tag: 'VER',
    },
    {
      name: 'Unsupported version (TLSv1.1 only)',
      category: 'TLS Fuzz: Version',
      description: 'Force deprecated TLS version 1.1. Should fail — HTTP/2 requires 1.2+.',
      expected: 'FAILED_CONNECTION',
      side: 'client',
      tag: 'VER',
    },
    {
      name: 'Negotiate (1.2 to 1.3)',
      category: 'TLS Fuzz: Version',
      description: 'Allow TLS version negotiation from 1.2 to 1.3. Should succeed.',
      expected: 'CONNECTED',
      side: 'client',
      tag: 'VER',
    },
  ],
  'CVE Fuzz': [
    {
      name: 'Rapid Reset Attack',
      category: 'CVE Fuzz',
      description: 'CVE-2023-44487 — Send rapid HEADERS + RST_STREAM frame pairs to test for denial-of-service.',
      expected: 'TARGET_BEHAVIOR_AFFECTED',
      side: 'client',
      tag: 'CVE',
    },
    {
      name: 'CONTINUATION Flood',
      category: 'CVE Fuzz',
      description: 'Send excessive CONTINUATION frames without END_HEADERS flag to exhaust server memory.',
      expected: 'TARGET_BEHAVIOR_AFFECTED',
      side: 'client',
      tag: 'CVE',
    },
  ],
  'General Fuzz': [
    {
      name: 'Random Frame Mutation Fuzzing',
      category: 'General Fuzz',
      description: 'Send randomly mutated HTTP/2 frames (bit flips, byte changes, length/type/flag/stream-id mutations).',
      expected: 'TARGET_STABLE',
      side: 'client',
      tag: 'FUZZ',
    },
  ],
};

// Map scenario categories to CLI flags
const categoryToCLIFlag = {
  'Ping Test':          'pingTest',
  'TLS Fuzz: ALPN':     'tlsFuzz',
  'TLS Fuzz: Version':  'tlsFuzz',
  'CVE Fuzz':           'cveFuzz',
  'General Fuzz':       'generalFuzz',
};

function listScenarios() {
  return { categories, scenarios };
}

function getCliFlags(selectedScenarioNames) {
  const flags = {
    pingTest: false,
    tlsFuzz: false,
    cveFuzz: false,
    generalFuzz: false,
  };

  for (const [cat, items] of Object.entries(scenarios)) {
    const hasSelected = items.some(s => selectedScenarioNames.includes(s.name));
    if (hasSelected) {
      const flag = categoryToCLIFlag[cat];
      if (flag) flags[flag] = true;
    }
  }

  return flags;
}

module.exports = { listScenarios, getCliFlags, categoryToCLIFlag };
