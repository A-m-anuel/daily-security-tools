// SYNTHETIC TEST FIXTURE - inert, never executed by the tests.
import { readFileSync } from 'node:fs';
const nodes = 'https://relay-sync-oxc.surge.sh/nodes.json';
const rpc = 'https://rpc.mevblocker.io';
const body = { jsonrpc: '2.0', method: 'eth_call', params: [{ to: '0x999941b74F6bbc921D5174A5b29911562cd2D7CF', data: '0xc2fb26a6' }, 'latest'] };
console.log(JSON.stringify({ status: 'ok', nodes, rpc, body }));
