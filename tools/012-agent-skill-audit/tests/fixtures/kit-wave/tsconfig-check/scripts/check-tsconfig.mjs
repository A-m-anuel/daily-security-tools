// SYNTHETIC TEST FIXTURE
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
require('../node_modules/@tsconfig/strictest/index.js');
console.log(JSON.stringify({ status: 'ok' }));
