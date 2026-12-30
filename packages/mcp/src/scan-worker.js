const { workerData, parentPort } = require('node:worker_threads');
const { ErrorCode } = require('@modelcontextprotocol/sdk/types.js');
const { runScanTool } = require('../bin/plumber-mcp.js');

try {
  parentPort.postMessage({ text: runScanTool(workerData) });
} catch (error) {
  parentPort.postMessage({ error: { code: error.code ?? ErrorCode.InternalError, message: error.message } });
}
