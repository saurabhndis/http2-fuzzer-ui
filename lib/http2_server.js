// http2-fuzzer-core/lib/http2_server.js
const http2 = require('http2');
const tls = require('tls');
const { generateSelfSignedCert } = require('./tls_utils');

class HTTP2Server {
    constructor(port, options = {}, logger = console) { // Added logger
        this.port = port;
        this.useTls = options.useTls !== false; // Default to true if not specified
        this.logger = logger; // Store logger
        this.server = null;
        this.tlsOptions = {
            ALPNProtocols: ['h2'], // Default ALPN for HTTP/2
            minVersion: options.minTlsVersion || 'TLSv1.2',
            maxVersion: options.maxTlsVersion || 'TLSv1.3',
            ...options.tls
        };
        this.certPromise = null;
    }

    async start() {
        if (this.server) {
            this.logger.log(`HTTP/2 server already running on port ${this.port}`); // Use logger
            return;
        }

        if (this.useTls) {
            // Generate self-signed certs if not provided
            if (!this.tlsOptions.key || !this.tlsOptions.cert) {
                if (!this.certPromise) {
                    this.certPromise = generateSelfSignedCert();
                }
                const { key, cert } = await this.certPromise;
                this.tlsOptions.key = key;
                this.tlsOptions.cert = cert;
            }
            this.server = http2.createSecureServer(this.tlsOptions);
        } else {
            this.server = http2.createServer();
        }


        this.server.on('error', (err) => {
            this.logger.error(`HTTP/2 server error: ${err.message}`); // Use logger
        });

        this.server.on('session', (session) => {
            this.logger.log('HTTP/2 server received new session.'); // Use logger
            session.on('error', (err) => {
                this.logger.error(`HTTP/2 session error: ${err.message}`); // Use logger
            });
            session.on('close', () => {
                this.logger.log('HTTP/2 session closed.'); // Use logger
            });
        });

        this.server.on('stream', (stream, headers, flags) => {
            const method = headers[':method'];
            const path = headers[':path'];

            this.logger.log(`HTTP/2 server received request: ${method} ${path}`); // Use logger

            stream.on('error', (err) => {
                this.logger.error(`HTTP/2 stream error: ${err.message}`); // Use logger
            });

            // For now, just send a simple response
            stream.respond({
                'content-type': 'text/plain',
                ':status': 200
            });
            stream.end('Hello from HTTP/2 fuzzer server!');
        });

        return new Promise((resolve, reject) => {
            this.server.listen(this.port, () => {
                this.logger.log(`HTTP/2 server listening on port ${this.port} (${this.useTls ? 'TLS' : 'cleartext'})`); // Use logger
                resolve();
            });
            this.server.on('error', reject);
        });
    }

    async stop() {
        if (this.server) {
            await new Promise((resolve, reject) => {
                this.server.close((err) => {
                    if (err) {
                        this.logger.error(`Error closing HTTP/2 server: ${err.message}`); // Use logger
                        return reject(err);
                    }
                    this.logger.log('HTTP/2 server stopped.'); // Use logger
                    this.server = null;
                    resolve();
                });
            });
        }
    }
}

module.exports = HTTP2Server;
