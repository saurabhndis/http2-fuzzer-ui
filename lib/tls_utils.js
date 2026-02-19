// http2-fuzzer-core/lib/tls_utils.js
const forge = require('node-forge');

/**
 * Generates a self-signed TLS certificate and key pair.
 * @returns {Promise<{key: string, cert: string}>} An object containing the PEM-encoded private key and certificate.
 */
async function generateSelfSignedCert() {
    return new Promise((resolve, reject) => {
        const pki = forge.pki;

        // Generate a keypair
        const keys = pki.rsa.generateKeyPair({ bits: 2048 });

        // Create a new certificate
        const cert = pki.createCertificate();
        cert.publicKey = keys.publicKey;
        cert.serialNumber = '01';
        cert.validity.notBefore = new Date();
        cert.validity.notAfter = new Date();
        cert.validity.notAfter.setFullYear(cert.validity.notBefore.getFullYear() + 1); // Valid for 1 year

        const attrs = [{
            name: 'commonName',
            value: 'localhost'
        }, {
            name: 'countryName',
            value: 'US'
        }, {
            shortName: 'ST',
            value: 'Virginia'
        }, {
            name: 'localityName',
            value: 'Blacksburg'
        }, {
            name: 'organizationName',
            value: 'Fuzzer'
        }, {
            shortName: 'OU',
            value: 'Testing'
        }];

        cert.setSubject(attrs);
        cert.setIssuer(attrs); // Self-signed

        // Add extensions
        cert.setExtensions([{
            name: 'basicConstraints',
            cA: true
        }, {
            name: 'keyUsage',
            keyCertSign: true,
            digitalSignature: true,
            nonRepudiation: true,
            keyEncipherment: true,
            dataEncipherment: true
        }, {
            name: 'extKeyUsage',
            serverAuth: true,
            clientAuth: true
        }, {
            name: 'subjectAltName',
            altNames: [{
                type: 2, // DNS
                value: 'localhost'
            }, {
                type: 7, // IP
                ip: '127.0.0.1'
            }]
        }]);

        // Sign the certificate
        cert.sign(keys.privateKey, forge.md.sha256.create());

        const pemKey = pki.privateKeyToPem(keys.privateKey);
        const pemCert = pki.certificateToPem(cert);

        resolve({ key: pemKey, cert: pemCert });
    });
}

module.exports = { generateSelfSignedCert };
