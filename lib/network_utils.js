// http2-fuzzer-core/lib/network_utils.js
const tls = require('tls');
const net = require('net');

/**
 * Performs a simple TCP connection test.
 * @param {string} host - The target host.
 * @param {number} port - The target port.
 * @param {number} timeout - Connection timeout in milliseconds.
 * @returns {Promise<boolean>} True if connection succeeds within timeout, false otherwise.
 */
async function testTcpConnection(host, port, timeout = 5000) {
    return new Promise((resolve) => {
        const socket = net.connect({ host, port, timeout });

        socket.on('connect', () => {
            socket.destroy(); // Close the socket immediately after connection
            resolve(true);
        });

        socket.on('timeout', () => {
            socket.destroy();
            resolve(false);
        });

        socket.on('error', (err) => {
            socket.destroy();
            resolve(false);
        });
    });
}

/**
 * Performs a simple TLS (HTTPS) connection test with ALPN 'h2'.
 * @param {string} host - The target host.
 * @param {number} port - The target port.
 * @param {number} timeout - Connection timeout in milliseconds.
 * @returns {Promise<boolean>} True if TLS connection with ALPN succeeds within timeout, false otherwise.
 */
async function testHttpsConnection(host, port, timeout = 5000) {
    return new Promise((resolve) => {
        const socket = tls.connect({
            host,
            port,
            timeout,
            rejectUnauthorized: false, // For testing against self-signed certs
            ALPNProtocols: ['h2']
        });

        socket.on('secureConnect', () => {
            socket.destroy(); // Close the socket immediately after secure connection
            resolve(true);
        });

        socket.on('timeout', () => {
            socket.destroy();
            resolve(false);
        });

        socket.on('error', (err) => {
            socket.destroy();
            resolve(false);
        });
    });
}

module.exports = {
    testTcpConnection,
    testHttpsConnection
};
