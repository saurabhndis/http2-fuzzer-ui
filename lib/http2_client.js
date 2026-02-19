// http2-fuzzer-core/lib/http2_client.js
const http2 = require('http2');
const tls = require('tls');
const net = require('net');
const forge = require('node-forge'); // For certificate generation/management if needed

class HTTP2Client {
    constructor(host, port, options = {}, logger = console) { // Added logger
        this.host = host;
        this.port = port;
        this.useTls = options.useTls !== false; // Default to true if not specified
        this.logger = logger; // Store logger
        this.tlsOptions = {
            ALPNProtocols: ['h2'], // Default ALPN for HTTP/2
            rejectUnauthorized: false, // For testing against self-signed certs
            minVersion: options.minTlsVersion || 'TLSv1.2',
            maxVersion: options.maxTlsVersion || 'TLSv1.3',
            ...options.tls
        };
        this.socket = null; // Underlying socket
        this.session = null; // HTTP/2 session if established
        this.connectPromise = null;
        this.rawFuzzingMode = options.rawFuzzingMode || false; // New flag
    }

    async connect() {
        if (this.connectPromise) {
            return this.connectPromise;
        }

        this.connectPromise = new Promise((resolve, reject) => {
            if (this.rawFuzzingMode) {
                const socket = this.useTls
                    ? tls.connect({ port: this.port, host: this.host, ...this.tlsOptions })
                    : net.connect({ port: this.port, host: this.host });

                const connectEvent = this.useTls ? 'secureConnect' : 'connect';
                socket.on(connectEvent, () => {
                    this.socket = socket;
                    const connectionType = this.useTls ? 'TLS' : 'cleartext';
                    this.logger.log(`Socket connected to ${this.host}:${this.port} in raw fuzzing mode (${connectionType}).`);
                    resolve(this.socket);
                });

                socket.on('error', (err) => {
                    this.logger.error(`Socket error: ${err.message}`);
                    this.disconnect();
                    reject(err);
                });

                socket.on('close', () => {
                    this.logger.log('Socket closed.');
                    this.socket = null;
                    this.connectPromise = null;
                });
            } else {
                const url = this.useTls ? `https://${this.host}:${this.port}` : `http://${this.host}:${this.port}`;
                this.session = http2.connect(url, {
                    ...(this.useTls ? this.tlsOptions : {})
                });

                this.session.on('connect', (session) => {
                    const connectionType = this.useTls ? 'TLS' : 'cleartext';
                    this.logger.log(`HTTP/2 client connected to ${this.host}:${this.port} (${connectionType})`);
                    this.socket = session.socket;
                    resolve(this.session);
                });

                this.session.on('error', (err) => {
                    this.logger.error(`HTTP/2 session error: ${err.message}`);
                    this.disconnect();
                    reject(err);
                });

                this.session.on('close', () => {
                    this.logger.log('HTTP/2 session closed.');
                    this.session = null;
                    this.connectPromise = null;
                });
            }
        });
        return this.connectPromise;
    }

    async sendRequest(path = '/', method = 'GET', headers = {}, payload = '') {
        if (this.rawFuzzingMode) {
            throw new Error('Cannot send high-level requests in raw fuzzing mode. Use sendRawBytes instead.');
        }
        if (!this.session) {
            await this.connect();
        }

        return new Promise((resolve, reject) => {
            const req = this.session.request({
                ':path': path,
                ':method': method,
                ...headers
            });

            req.on('response', (headers, flags) => {
                let data = '';
                req.on('data', (chunk) => {
                    data += chunk;
                });
                req.on('end', () => {
                    resolve({ headers, data });
                });
            });

            req.on('error', (err) => {
                reject(err);
            });

            if (payload) {
                req.write(payload);
            }
            req.end();
        });
    }

    sendRawBytes(buffer) {
        if (!this.socket) {
            throw new Error('Socket not connected. Call connect() first.');
        }
        if (!Buffer.isBuffer(buffer)) {
            throw new Error('Input must be a Buffer.');
        }
        return this.socket.write(buffer);
    }

    disconnect() {
        if (this.session) {
            this.session.destroy();
            this.session = null;
        }
        if (this.socket) {
            this.socket.destroy();
            this.socket = null;
        }
        this.connectPromise = null;
    }
}

module.exports = HTTP2Client;
