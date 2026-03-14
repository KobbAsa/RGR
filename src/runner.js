const { spawn } = require('child_process');
const crypto = require('crypto');

const nodes = ['NodeA', 'NodeB', 'NodeC', 'NodeD', 'NodeE', 'NodeF', 'NodeG'];
const processes = [];

console.log("=== STARTING NETWORK SIMULATION (TLS HANDSHAKE) ===");

// 1. Generate Root CA Keys once
const caKeys = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' }
});

nodes.forEach(nodeId => {
    const p = spawn('node', ['node-process.js', nodeId], {
        cwd: __dirname,
        stdio: 'pipe',
        // Pass CA keys via ENV
        env: {
            ...process.env,
            CA_PUBLIC_KEY: caKeys.publicKey,
            CA_PRIVATE_KEY: caKeys.privateKey
        }
    });

    p.stdout.on('data', (data) => process.stdout.write(data.toString()));
    p.stderr.on('data', (data) => process.stderr.write(`[ERR ${nodeId}] ${data}`));
    processes.push({ id: nodeId, proc: p });
});

// Task 1: TLS Handshake
setTimeout(() => {
    console.log("\n>>> TASK 1: NodeC (Leaf 1) initiates TLS with NodeG (Leaf 2)...");
    console.log(">>> Expected Route: NodeC -> NodeA -> NodeB -> NodeG");
    const nodeC = processes.find(p => p.id === 'NodeC');
    nodeC.proc.stdin.write("connect NodeG\n");
}, 4000)

// Task 2: Broadcast
setTimeout(() => {
    console.log("\n>>> TASK 2: NodeB (Hub 2) broadcasts to everyone...");
    const nodeB = processes.find(p => p.id === 'NodeB');
    nodeB.proc.stdin.write("broadcast\n");
}, 15000);

// Shutdown
setTimeout(() => {
    console.log("\n--- Stopping Network ---");
    processes.forEach(p => p.proc.kill());
    process.exit();
}, 25000);