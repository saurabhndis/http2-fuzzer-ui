// http2-fuzzer-core/lib/frame_generator.js
/**
 * Utility functions for generating raw HTTP/2 frames.
 * Based on RFC 7540, Section 4.1 Frame Format.
 */

const FrameType = {
    DATA: 0x0,
    HEADERS: 0x1,
    PRIORITY: 0x2,
    RST_STREAM: 0x3,
    SETTINGS: 0x4,
    PUSH_PROMISE: 0x5,
    PING: 0x6,
    GOAWAY: 0x7,
    WINDOW_UPDATE: 0x8,
    CONTINUATION: 0x9
};

const Flag = {
    END_STREAM: 0x1,
    END_HEADERS: 0x4,
    PADDED: 0x8,
    PRIORITY: 0x20,
    ACK: 0x1, // For PING and SETTINGS
};

/**
 * Creates a raw HTTP/2 frame header (9 bytes).
 * @param {number} length - The length of the frame payload.
 * @param {number} type - The frame type (see FrameType enum).
 * @param {number} flags - The frame flags (bitwise OR of Flag enum).
 * @param {number} streamId - The stream identifier.
 * @returns {Buffer} The 9-byte frame header.
 */
function createFrameHeader(length, type, flags, streamId) {
    const header = Buffer.alloc(9);

    // Length (24 bits)
    header.writeUIntBE(length, 0, 3);
    // Type (8 bits)
    header.writeUInt8(type, 3);
    // Flags (8 bits)
    header.writeUInt8(flags, 4);
    // Stream Identifier (31 bits, R bit is ignored and assumed 0)
    header.writeUIntBE(streamId & 0x7FFFFFFF, 5, 4); // Ensure R bit is 0

    return header;
}

/**
 * Generates a SETTINGS frame.
 * @param {Array<[number, number]>} settings - An array of [identifier, value] pairs.
 * @param {number} flags - Flags for the SETTINGS frame (e.g., Flag.ACK).
 * @param {number} streamId - Stream ID (must be 0 for SETTINGS).
 * @returns {Buffer} The complete SETTINGS frame.
 */
function createSettingsFrame(settings, flags = 0x0, streamId = 0x0) {
    if (streamId !== 0) {
        throw new Error('SETTINGS frame must use stream ID 0.');
    }

    let payload = Buffer.alloc(0);
    if (settings && settings.length > 0) {
        payload = Buffer.alloc(settings.length * 6); // Each setting is 6 bytes (2 for ID, 4 for value)
        let offset = 0;
        settings.forEach(([identifier, value]) => {
            payload.writeUInt16BE(identifier, offset);
            payload.writeUInt32BE(value, offset + 2);
            offset += 6;
        });
    }

    const header = createFrameHeader(payload.length, FrameType.SETTINGS, flags, streamId);
    return Buffer.concat([header, payload]);
}

/**
 * Generates a PING frame.
 * @param {Buffer} opaqueData - 8 bytes of opaque data.
 * @param {number} flags - Flags for the PING frame (e.g., Flag.ACK).
 * @param {number} streamId - Stream ID (must be 0 for PING).
 * @returns {Buffer} The complete PING frame.
 */
function createPingFrame(opaqueData, flags = 0x0, streamId = 0x0) {
    if (streamId !== 0) {
        throw new Error('PING frame must use stream ID 0.');
    }
    if (!Buffer.isBuffer(opaqueData) || opaqueData.length !== 8) {
        throw new Error('PING frame opaqueData must be an 8-byte Buffer.');
    }

    const header = createFrameHeader(8, FrameType.PING, flags, streamId);
    return Buffer.concat([header, opaqueData]);
}

/**
 * Generates a GOAWAY frame.
 * @param {number} lastStreamId - The last stream identifier that the sender of the GOAWAY frame might have processed.
 * @param {number} errorCode - The error code (e.g., 0 for NO_ERROR).
 * @param {Buffer} debugData - Optional debug data.
 * @param {number} streamId - Stream ID (must be 0 for GOAWAY).
 * @returns {Buffer} The complete GOAWAY frame.
 */
function createGoAwayFrame(lastStreamId, errorCode, debugData = Buffer.alloc(0), streamId = 0x0) {
    if (streamId !== 0) {
        throw new Error('GOAWAY frame must use stream ID 0.');
    }

    const payload = Buffer.alloc(8 + debugData.length);
    payload.writeUIntBE(lastStreamId & 0x7FFFFFFF, 0, 4); // Ensure R bit is 0
    payload.writeUInt32BE(errorCode, 4);
    debugData.copy(payload, 8);

    const header = createFrameHeader(payload.length, FrameType.GOAWAY, 0x0, streamId);
    return Buffer.concat([header, payload]);
}


// Placeholder for other frame types like HEADERS, DATA, etc.
// These will be more complex due to HPACK for HEADERS and stream management for DATA.
// For now, focusing on connection-level frames and simpler stream frames.

module.exports = {
    FrameType,
    Flag,
    createFrameHeader,
    createSettingsFrame,
    createPingFrame,
    createGoAwayFrame,
    // Add other frame creation functions here
};
