// Client microphone for Foundation Sunshine (a Sunshine protocol extension).
//
// The host announces the stream in its DESCRIBE answer ("m=audio <port> RTP/AVP 96", Opus mono
// 48 kHz, 20 ms frames) and accepts it after RTSP SETUP "streamid=mic". Each Opus frame goes in
// one UDP datagram behind a 12-byte RTP-style header. The header fields are little-endian; the
// payload is AES-128-CBC with PKCS#7 padding under the audio key when the host asked for
// microphone encryption (SS_ENC_MIC), with the IV the audio stream uses: big-endian
// (key id + sequence number) followed by zeros.

#include "Limelight-internal.h"

#define MIC_PACKET_TYPE_OPUS 0x61
#define MIC_MAX_OPUS_BYTES 1200

#pragma pack(push, 1)
typedef struct _MIC_PACKET_HEADER {
    uint8_t header;
    uint8_t packetType;
    uint16_t sequenceNumber;
    uint32_t timestamp;
    uint32_t ssrc;
} MIC_PACKET_HEADER;
#pragma pack(pop)

uint16_t MicSdpPortNumber;
uint16_t MicPortNumber;
bool MicEncryptionEnabled;

// Initialized statically, not with PltCreateMutex(): it outlives connections, because the client's
// capture thread may still be sending while one ends, and cleanupPlatform() asserts (in debug
// builds) that every created mutex was deleted by then.
#ifdef LC_WINDOWS
static PLT_MUTEX micLock = SRWLOCK_INIT;
#else
static PLT_MUTEX micLock = PTHREAD_MUTEX_INITIALIZER;
#endif
static bool micOpen;
static SOCKET micSocket = INVALID_SOCKET;
static LC_SOCKADDR micAddr;
static PPLT_CRYPTO_CONTEXT micCipher;
static uint32_t micKeyId;
static uint16_t micSequence;
static uint64_t micStartMs;

static uint32_t toLe32(uint32_t v) {
    unsigned char b[4] = { (unsigned char)v, (unsigned char)(v >> 8), (unsigned char)(v >> 16), (unsigned char)(v >> 24) };
    uint32_t out;
    memcpy(&out, b, sizeof(out));
    return out;
}

static uint16_t toLe16(uint16_t v) {
    unsigned char b[2] = { (unsigned char)v, (unsigned char)(v >> 8) };
    uint16_t out;
    memcpy(&out, b, sizeof(out));
    return out;
}

void resetMicrophoneStream(void) {
    PltLockMutex(&micLock);
    MicSdpPortNumber = 0;
    MicPortNumber = 0;
    MicEncryptionEnabled = false;
    micOpen = false;
    PltUnlockMutex(&micLock);
}

// Parses the host's microphone port out of the DESCRIBE answer; 0 when there is none.
void parseMicrophoneSdp(const char* sdp) {
    const char* line = sdp;
    MicSdpPortNumber = 0;
    while (line != NULL && *line != '\0') {
        unsigned int port;
        if (strncmp(line, "m=audio ", 8) == 0 && sscanf(line + 8, "%u", &port) == 1 && port > 0 && port <= 65535) {
            MicSdpPortNumber = (uint16_t)port;
            return;
        }
        line = strchr(line, '\n');
        if (line != NULL) {
            line++;
        }
    }
}

static void closeMicrophoneLocked(void) {
    micOpen = false;
    if (micSocket != INVALID_SOCKET) {
        closeSocket(micSocket);
        micSocket = INVALID_SOCKET;
    }
    if (micCipher != NULL) {
        PltDestroyCryptoContext(micCipher);
        micCipher = NULL;
    }
}

static bool openMicrophoneLocked(void) {
    if (micOpen) {
        return true;
    }
    if (MicPortNumber == 0) {
        return false;
    }
    micSocket = bindUdpSocket(RemoteAddr.ss_family, &LocalAddr, AddrLen, 0, SOCK_QOS_TYPE_AUDIO);
    if (micSocket == INVALID_SOCKET) {
        return false;
    }
    memcpy(&micAddr, &RemoteAddr, sizeof(micAddr));
    SET_PORT(&micAddr, MicPortNumber);
    if (MicEncryptionEnabled) {
        micCipher = PltCreateCryptoContext();
        if (micCipher == NULL) {
            closeMicrophoneLocked();
            return false;
        }
    }
    memcpy(&micKeyId, StreamConfig.remoteInputAesIv, sizeof(micKeyId));
    micKeyId = BE32(micKeyId);
    micSequence = 0;
    micStartMs = PltGetMillis();
    micOpen = true;
    Limelog("Microphone stream: port %u, encryption %s\n", MicPortNumber, MicEncryptionEnabled ? "on" : "off");
    return true;
}

void stopMicrophoneStream(void) {
    PltLockMutex(&micLock);
    closeMicrophoneLocked();
    MicPortNumber = 0;
    PltUnlockMutex(&micLock);
}

bool LiHasMicrophoneStream(void) {
    return MicPortNumber != 0;
}

int LiSendMicrophoneOpusData(const unsigned char* opusData, int length) {
    unsigned char packet[sizeof(MIC_PACKET_HEADER) + ROUND_TO_PKCS7_PADDED_LEN(MIC_MAX_OPUS_BYTES + 1)];
    MIC_PACKET_HEADER* header = (MIC_PACKET_HEADER*)packet;
    int payloadLength = length;
    int ret;

    if (opusData == NULL || length <= 0 || length > MIC_MAX_OPUS_BYTES) {
        return -1;
    }

    PltLockMutex(&micLock);
    if (!openMicrophoneLocked()) {
        PltUnlockMutex(&micLock);
        return -1;
    }

    header->header = 0x80;
    header->packetType = MIC_PACKET_TYPE_OPUS;
    header->sequenceNumber = toLe16(micSequence);
    header->timestamp = toLe32((uint32_t)(PltGetMillis() - micStartMs));
    header->ssrc = toLe32(micKeyId);

    if (MicEncryptionEnabled) {
        unsigned char iv[16] = { 0 };
        uint32_t ivSeq = BE32(micKeyId + micSequence);
        memcpy(iv, &ivSeq, sizeof(ivSeq));
        payloadLength = (int)(sizeof(packet) - sizeof(MIC_PACKET_HEADER));
        if (!PltEncryptMessage(micCipher, ALGORITHM_AES_CBC,
                               CIPHER_FLAG_RESET_IV | CIPHER_FLAG_FINISH | CIPHER_FLAG_PAD_TO_BLOCK_SIZE,
                               (unsigned char*)StreamConfig.remoteInputAesKey, sizeof(StreamConfig.remoteInputAesKey),
                               iv, sizeof(iv),
                               NULL, 0,
                               (unsigned char*)opusData, length,
                               packet + sizeof(MIC_PACKET_HEADER), &payloadLength)) {
            PltUnlockMutex(&micLock);
            return -1;
        }
    }
    else {
        memcpy(packet + sizeof(MIC_PACKET_HEADER), opusData, length);
    }

    micSequence++;
    ret = (int)sendto(micSocket, (char*)packet, (int)(sizeof(MIC_PACKET_HEADER) + payloadLength), 0,
                      (struct sockaddr*)&micAddr, AddrLen);
    PltUnlockMutex(&micLock);
    return ret < 0 ? -1 : 0;
}
