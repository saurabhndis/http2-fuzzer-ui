// http2-fuzzer-core/lib/fuzz_mutator.js
/**
 * Utility functions for fuzzing and mutating raw HTTP/2 frames.
 * Takes a Buffer representing an HTTP/2 frame and applies various mutations.
 */

const { createFrameHeader } = require('./frame_generator'); // Re-use header creation logic if needed

/**
 * Mutates a given Buffer by flipping a random bit.
 * @param {Buffer} buffer - The buffer to mutate.
 * @returns {Buffer} A new buffer with one random bit flipped.
 */
function flipRandomBit(buffer) {
    if (buffer.length === 0) return Buffer.from([]);
    const mutatedBuffer = Buffer.from(buffer);
    const byteIndex = Math.floor(Math.random() * mutatedBuffer.length);
    const bitIndex = Math.floor(Math.random() * 8);
    mutatedBuffer[byteIndex] ^= (1 << bitIndex);
    return mutatedBuffer;
}

/**
 * Mutates a given Buffer by changing a random byte to a random value.
 * @param {Buffer} buffer - The buffer to mutate.
 * @returns {Buffer} A new buffer with one random byte changed.
 */
function changeRandomByte(buffer) {
    if (buffer.length === 0) return Buffer.from([]);
    const mutatedBuffer = Buffer.from(buffer);
    const byteIndex = Math.floor(Math.random() * mutatedBuffer.length);
    mutatedBuffer[byteIndex] = Math.floor(Math.random() * 256); // Random byte value
    return mutatedBuffer;
}

/**
 * Manipulates the length field of an HTTP/2 frame header.
 * @param {Buffer} frameBuffer - The complete HTTP/2 frame buffer.
 * @param {string} type - Type of length manipulation ('random', 'too-long', 'too-short', 'zero').
 * @returns {Buffer} A new buffer with the mutated length field.
 */
function mutateFrameLength(frameBuffer, type = 'random') {
    if (frameBuffer.length < 9) { // Must at least have a header
        console.warn('Frame buffer too short to mutate length field.');
        return Buffer.from(frameBuffer);
    }
    const mutatedBuffer = Buffer.from(frameBuffer);
    let newLength;
    const originalPayloadLength = frameBuffer.readUIntBE(0, 3);
    const actualPayloadLength = frameBuffer.length - 9; // Actual length of payload present

    switch (type) {
        case 'zero':
            newLength = 0;
            break;
        case 'too-long':
            newLength = Math.min(0xFFFFFF, actualPayloadLength + Math.floor(Math.random() * 1024) + 1); // Add 1 to ensure it's longer
            break;
        case 'too-short':
            newLength = Math.max(0, actualPayloadLength - Math.floor(Math.random() * actualPayloadLength) - 1); // Subtract 1 to ensure it's shorter
            break;
        case 'random':
        default:
            newLength = Math.floor(Math.random() * 0xFFFFFF); // Random 24-bit value
            break;
    }

    mutatedBuffer.writeUIntBE(newLength, 0, 3);
    return mutatedBuffer;
}

/**
 * Manipulates the frame type field of an HTTP/2 frame header.
 * @param {Buffer} frameBuffer - The complete HTTP/2 frame buffer.
 * @param {number} newType - The new frame type to set. If undefined, a random type is used.
 * @returns {Buffer} A new buffer with the mutated type field.
 */
function mutateFrameType(frameBuffer, newType) {
    if (frameBuffer.length < 9) {
        console.warn('Frame buffer too short to mutate type field.');
        return Buffer.from(frameBuffer);
    }
    const mutatedBuffer = Buffer.from(frameBuffer);
    if (newType === undefined) {
        // HTTP/2 defines types 0-9. Max value for 8 bits is 255.
        // We can pick a random value outside of the defined range to fuzz.
        newType = Math.floor(Math.random() * 256);
    }
    mutatedBuffer.writeUInt8(newType, 3);
    return mutatedBuffer;
}

/**
 * Manipulates the frame flags field of an HTTP/2 frame header.
 * @param {Buffer} frameBuffer - The complete HTTP/2 frame buffer.
 * @param {number} newFlags - The new flags to set. If undefined, random flags are used.
 * @returns {Buffer} A new buffer with the mutated flags field.
 */
function mutateFrameFlags(frameBuffer, newFlags) {
    if (frameBuffer.length < 9) {
        console.warn('Frame buffer too short to mutate flags field.');
        return Buffer.from(frameBuffer);
    }
    const mutatedBuffer = Buffer.from(frameBuffer);
    if (newFlags === undefined) {
        newFlags = Math.floor(Math.random() * 256); // Random 8-bit value
    }
    mutatedBuffer.writeUInt8(newFlags, 4);
    return mutatedBuffer;
}

/**
 * Manipulates the stream ID field of an HTTP/2 frame header.
 * @param {Buffer} frameBuffer - The complete HTTP/2 frame buffer.
 * @param {number} newStreamId - The new stream ID to set. If undefined, a random ID is used.
 * @returns {Buffer} A new buffer with the mutated stream ID field.
 */
function mutateStreamId(frameBuffer, newStreamId) {
    if (frameBuffer.length < 9) {
        console.warn('Frame buffer too short to mutate stream ID field.');
        return Buffer.from(frameBuffer);
    }
    const mutatedBuffer = Buffer.from(frameBuffer);
    if (newStreamId === undefined) {
        // Stream IDs are 31-bit. 0xFFFFFFFF for full 32-bit, but need to clear MSB.
        newStreamId = Math.floor(Math.random() * 0x7FFFFFFF); // Random 31-bit value
    }
    mutatedBuffer.writeUIntBE(newStreamId & 0x7FFFFFFF, 5, 4); // Ensure R bit is 0
    return mutatedBuffer;
}

/**
 * Applies a random mutation from the available mutation functions to a frame.
 * @param {Buffer} frameBuffer - The complete HTTP/2 frame buffer.
 * @returns {Buffer} A new buffer with a random mutation applied.
 */
function applyRandomMutation(frameBuffer) {
    const mutations = [
        flipRandomBit,
        changeRandomByte,
        (buf) => mutateFrameLength(buf, 'random'),
        (buf) => mutateFrameLength(buf, 'too-long'),
        (buf) => mutateFrameLength(buf, 'too-short'),
        (buf) => mutateFrameLength(buf, 'zero'),
        mutateFrameType,
        mutateFrameFlags,
        mutateStreamId
        // Add more specific payload mutations later
    ];
    const randomIndex = Math.floor(Math.random() * mutations.length);
    return mutations[randomIndex](frameBuffer);
}


module.exports = {
    flipRandomBit,
    changeRandomByte,
    mutateFrameLength,
    mutateFrameType,
    mutateFrameFlags,
    mutateStreamId,
    applyRandomMutation
};
