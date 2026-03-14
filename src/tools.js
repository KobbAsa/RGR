const crypto = require('crypto');

// New Topology
//
// Double Star
//
const TOPOLOGY = {
    'NodeA': { port: 3000, neighbors: [3001, 3002, 3003] }, // Hub 1
    'NodeB': { port: 3001, neighbors: [3000, 3004, 3005, 3006] }, // Hub 2
    'NodeC': { port: 3002, neighbors: [3000] },
    'NodeD': { port: 3003, neighbors: [3000] },
    'NodeE': { port: 3004, neighbors: [3001] },
    'NodeF': { port: 3005, neighbors: [3001] },
    'NodeG': { port: 3006, neighbors: [3001] }
};

const PACKET_SIZE = 128; // Simulate radio packet limit

const CryptoUtils = {
    generateKeyPair: () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }),

    publicEncrypt: (pub, data) => crypto.publicEncrypt(pub, Buffer.from(data)),

    privateDecrypt: (priv, data) => crypto.privateDecrypt(priv, data),

    symmetricEncrypt: (key, text) => {
        const iv = crypto.randomBytes(16);
        const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
        let enc = cipher.update(text, 'utf8', 'hex');
        enc += cipher.final('hex');
        return JSON.stringify({ iv: iv.toString('hex'), data: enc });
    },

    symmetricDecrypt: (key, pkg) => {
        const { iv, data } = JSON.parse(pkg);
        const decipher = crypto.createDecipheriv('aes-256-cbc', key, Buffer.from(iv, 'hex'));
        let dec = decipher.update(data, 'hex', 'utf8');
        dec += decipher.final('utf8');
        return dec;
    },

    deriveSessionKey: (s1, s2, premaster) => {
        const hash = crypto.createHash('sha256');
        hash.update(s1 + s2 + premaster);
        return hash.digest();
    }
};

// --- CA SETUP ---
// Keys are retrieved from env to ensure all nodes share the same Root CA
const caPublicKeyPem = process.env.CA_PUBLIC_KEY;
const caPrivateKeyPem = process.env.CA_PRIVATE_KEY;

const CA = {
    issue: (id, nodePubPEM) => {
        // Fallback for standalone run
        const priv = caPrivateKeyPem ? crypto.createPrivateKey(caPrivateKeyPem) : CryptoUtils.generateKeyPair().privateKey;
        const data = id + nodePubPEM;
        const sign = crypto.sign("sha256", Buffer.from(data), priv);
        return { nodeId: id, publicKey: nodePubPEM, signature: sign.toString('hex') };
    },
    verify: (cert) => {
        const pub = caPublicKeyPem ? crypto.createPublicKey(caPublicKeyPem) : CryptoUtils.generateKeyPair().publicKey;
        const data = cert.nodeId + cert.publicKey;
        try {
            return crypto.verify("sha256", Buffer.from(data), pub, Buffer.from(cert.signature, 'hex'));
        } catch (e) { return false; }
    }
};

module.exports = { TOPOLOGY, PACKET_SIZE, CryptoUtils, CA };