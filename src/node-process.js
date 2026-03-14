const net = require('net');
const crypto = require('crypto');
const { TOPOLOGY, PACKET_SIZE, CryptoUtils, CA } = require('./tools');

// Get Node ID from args
const MY_ID = process.argv[2];
if (!MY_ID || !TOPOLOGY[MY_ID]) {
    console.error("Please provide a valid Node ID (NodeA, NodeB...)");
    process.exit(1);
}

const MY_PORT = TOPOLOGY[MY_ID].port;
const MY_KEYS = CryptoUtils.generateKeyPair();
// Issue certificate on startup
const MY_CERT = CA.issue(MY_ID, MY_KEYS.publicKey.export({ type: 'pkcs1', format: 'pem' }));

const neighborSockets = new Map();
const sessions = new Map();
const reassemblyBuffers = new Map();

// Helper to visualize certificates in logs
function printCertInfo(cert) {
    const shortSig = cert.signature.substring(0, 16) + '...';
    const shortKey = cert.publicKey.replace(/\n/g, '').substring(26, 50) + '...';
    console.log(`\t[Certificate] Owner: ${cert.nodeId} | Key: ${shortKey} | Sig: ${shortSig}`);
}

// --- 1. SERVER LOGIC ---
const server = net.createServer((socket) => {
    handleConnection(socket);
});

server.listen(MY_PORT, () => {
    console.log(`[${MY_ID}] Listening on port ${MY_PORT}`);
    connectToNeighbors();
});

// --- 2. CLIENT LOGIC ---
function connectToNeighbors() {
    const neighbors = TOPOLOGY[MY_ID].neighbors;
    neighbors.forEach(port => {
        if (port > MY_PORT) {
            const socket = net.createConnection({ port }, () => {
                console.log(`[${MY_ID}] Connected to neighbor on port ${port}`);
                handleConnection(socket);
            });

            socket.on('error', (err) => {
                // We don't need to crash, just log and skip
                // The server part of the neighbor will eventually connect to us
            });
        }
    });
}

// --- 3. DATA STREAM HANDLING ---
function handleConnection(socket) {
    let buffer = '';
    socket.on('data', (chunk) => {
        buffer += chunk.toString();
        let lines = buffer.split('\n');
        buffer = lines.pop();
        for (let line of lines) {
            if (line.trim()) {
                try {
                    processPacket(JSON.parse(line));
                } catch (e) { /* skip corrupted packets */ }
            }
        }
    });

    socket.on('error', () => { });
}

// --- 4. ROUTING (BFS) ---
function getNextHop(targetId) {
    const myNeighbors = TOPOLOGY[MY_ID].neighbors;
    const targetPort = TOPOLOGY[targetId].port;
    if (myNeighbors.includes(targetPort)) return targetPort;

    let queue = [[MY_ID]];
    let visited = new Set([MY_ID]);

    while (queue.length > 0) {
        let path = queue.shift();
        let node = path[path.length - 1];
        if (node === targetId) {
            const nextNodeId = path[1];
            return TOPOLOGY[nextNodeId].port;
        }

        const neighborsPorts = TOPOLOGY[node].neighbors;
        const neighborIds = Object.keys(TOPOLOGY).filter(key => neighborsPorts.includes(TOPOLOGY[key].port));

        for (let neighbor of neighborIds) {
            if (!visited.has(neighbor)) {
                visited.add(neighbor);
                queue.push([...path, neighbor]);
            }
        }
    }
    return null;
}

// --- 5. SENDING PACKETS ---
function sendPacket(toId, type, payload, originalSender = MY_ID) {
    // Determine the next hop in the Double Star topology using BFS
    const nextHopPort = getNextHop(toId);
    if (!nextHopPort) {
        console.error(`[${MY_ID}] Routing error: No path to ${toId}`);
        return;
    }

    const fullMsg = JSON.stringify({ from: originalSender, to: toId, type, payload });

    // Establish a TCP connection to the neighbor (next hop)
    const client = net.createConnection({ port: nextHopPort }, () => {
        console.log(`[${MY_ID}] 📡 Sending ${fullMsg.length} bytes to ${toId} via port ${nextHopPort}`);

        for (let i = 0; i < fullMsg.length; i += PACKET_SIZE) {
            const chunk = fullMsg.substring(i, i + PACKET_SIZE);
            client.write(chunk);
        }

        // Append a newline character as a frame delimiter for the receiver's buffer
        client.write('\n');
        client.end();
    });

    // Silent error handling for connection drops or unreachable neighbors
    client.on('error', () => {
        console.error(`[${MY_ID}] Failed to connect to neighbor on port ${nextHopPort}`);
    });
}

// --- 6. TLS LOGIC & HANDSHAKE STEPS ---
function processPacket(pkg) {
    // 1. ROUTING / TRANSIT
    if (pkg.to !== MY_ID && pkg.to !== 'BROADCAST') {
        console.log(`[${MY_ID}] Transit: ${pkg.from} -> ${pkg.to}`);
        sendPacket(pkg.to, pkg.type, pkg.payload, pkg.from);
        return;
    }

    const { from, type, payload } = pkg;

    // 2. BROADCAST
    if (type === 'BROADCAST') {
        console.log(`[${MY_ID}] 📢 BROADCAST from ${from}: ${payload}`);
        return;
    }

    let session = sessions.get(from) || {};

    switch (type) {
        // --- STEP 1: Client Hello ---
        case 'CLIENT_HELLO':
            console.log(`\n[${MY_ID}] [TLS Step 1] Received Client Hello from ${from}.`);
            console.log(`\tClient Random: ${payload.rand}`);

            // --- STEP 2: Server Hello ---
            const sRand = crypto.randomBytes(16).toString('hex');
            sessions.set(from, { role: 'server', cRand: payload.rand, sRand });

            console.log(`[${MY_ID}] [TLS Step 2] Sending Server Hello + Certificate.`);
            printCertInfo(MY_CERT);

            sendPacket(from, 'SERVER_HELLO', {
                msg: "hello server", rand: sRand, cert: MY_CERT
            });
            break;

        case 'SERVER_HELLO':
            if (!session.role) return;
            console.log(`\n[${MY_ID}] [TLS Step 2] Received Server Hello from ${from}.`);
            console.log(`\tServer Random: ${payload.rand}`);
            printCertInfo(payload.cert);

            // --- STEP 3: Authentication ---
            console.log(`[${MY_ID}] [TLS Step 3] Verifying Certificate with CA...`);
            if (!CA.verify(payload.cert)) {
                console.error(`[${MY_ID}] CA Verification FAILED for ${from}!`);
                return;
            }
            console.log(`[${MY_ID}] CA Verification SUCCESS.`);

            // --- STEP 4: Key Exchange (Client) ---
            console.log(`[${MY_ID}] [TLS Step 4] Generating & Encrypting Premaster Secret.`);
            const premaster = crypto.randomBytes(16).toString('hex');
            const servPub = crypto.createPublicKey(payload.cert.publicKey);
            const encPre = CryptoUtils.publicEncrypt(servPub, Buffer.from(premaster));

            session.sRand = payload.rand;

            // --- STEP 5: Session Key Gen (Client) ---
            console.log(`[${MY_ID}] [TLS Step 5] Deriving Session Key (AES)...`);
            session.key = CryptoUtils.deriveSessionKey(session.cRand, session.sRand, premaster);
            sessions.set(from, session);

            sendPacket(from, 'KEY_EXCHANGE', { encPre: encPre.toString('hex') });

            // --- STEP 6: Finished (Client) ---
            console.log(`[${MY_ID}] [TLS Step 6] Sending 'Ready' (Encrypted)...`);
            sendPacket(from, 'FINISHED', { data: CryptoUtils.symmetricEncrypt(session.key, "ready") });

            break;

        case 'KEY_EXCHANGE':
            console.log(`\n[${MY_ID}] [TLS Step 4] Received Encrypted Premaster.`);
            const decPre = CryptoUtils.privateDecrypt(MY_KEYS.privateKey, Buffer.from(payload.encPre, 'hex')).toString();
            console.log(`[${MY_ID}] \tDecrypting... Success.`);

            // --- STEP 5: Session Key Gen (Server) ---
            console.log(`[${MY_ID}] [TLS Step 5] Deriving Session Key (AES)...`);
            session.key = CryptoUtils.deriveSessionKey(session.cRand, session.sRand, decPre);
            sessions.set(from, session);

            // --- STEP 6: Finished (Server) ---
            console.log(`[${MY_ID}] [TLS Step 6] Sending 'Ready' (Encrypted)...`);
            sendPacket(from, 'FINISHED', { data: CryptoUtils.symmetricEncrypt(session.key, "ready") });
            break;

        case 'FINISHED':
            // --- STEP 7: Handshake Complete ---
            const check = CryptoUtils.symmetricDecrypt(session.key, payload.data);
            if (check === 'ready') {
                console.log(`[${MY_ID}] [TLS Step 7] Handshake FINISHED with ${from}. Secure Channel Established 🔒`);
                session.stage = 'SECURE';
                sessions.set(from, session);

                if (session.role === 'client') {
                    console.log(`[${MY_ID}] >> Sending Secure Data to ${from}...`);
                    sendPacket(from, 'SECURE_DATA', { data: CryptoUtils.symmetricEncrypt(session.key, "Secret Chat Message: Hello World!") });
                }
            }
            break;

        case 'SECURE_DATA':
            if (session.stage === 'SECURE') {
                const text = CryptoUtils.symmetricDecrypt(session.key, payload.data);
                console.log(`\n[${MY_ID}] 📨 [SECURE MSG] Received from ${from}: "${text}"`);
            }
            break;
    }
}

// CLI Commands
process.stdin.on('data', (data) => {
    const cmd = data.toString().trim().split(' ');
    if (cmd[0] === 'connect') {
        const target = cmd[1];
        console.log(`[${MY_ID}] [TLS Step 1] Initiating Handshake with ${target}...`);
        const cRand = crypto.randomBytes(16).toString('hex');
        sessions.set(target, { role: 'client', cRand });
        sendPacket(target, 'CLIENT_HELLO', { msg: 'hi', rand: cRand });
    } else if (cmd[0] === 'broadcast') {
        Object.keys(TOPOLOGY).forEach(node => {
            if (node !== MY_ID) sendPacket(node, 'BROADCAST', "Global Alert!");
        });
    }
});