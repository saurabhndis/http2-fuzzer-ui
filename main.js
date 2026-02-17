// http2-fuzzer-ui/main.js
const { app, BrowserWindow, ipcMain } = require('electron');
const path = require('path');
const { spawn } = require('child_process');
const { Reporter } = require('../http2-fuzzer-core/cli');
const { listScenarios, getCliFlags } = require('./scenarios');

let mainWindow;
let fuzzingChildProcess = null; // To hold the child process instance

function createWindow() {
    mainWindow = new BrowserWindow({
        width: 1200,
        height: 950,
        minWidth: 900,
        minHeight: 700,
        backgroundColor: '#0d1117',
        webPreferences: {
            preload: path.join(__dirname, 'preload.js'),
            contextIsolation: true,
            nodeIntegration: false,
            sandbox: false,
        },
        title: 'HTTP/2 Protocol Fuzzer',
    });

    mainWindow.loadFile(path.join(__dirname, 'index.html'));
}

app.whenReady().then(() => {
    createWindow();

    app.on('activate', () => {
        if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
});

app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
});


// --- IPC Handlers ---

// List all available scenarios (categories + individual tests)
ipcMain.handle('list-scenarios', () => {
    return listScenarios();
});

ipcMain.handle('start-fuzzing', async (event, options) => {
    if (fuzzingChildProcess) {
        console.warn('Fuzzing already in progress. Ignoring new request.');
        mainWindow.webContents.send('fuzzing-update', 'Fuzzing already in progress.');
        return { success: false, message: 'Fuzzing already in progress.' };
    }

    // Custom Reporter to send structured JSON output to stdout of child process
    // This Reporter is instantiated in the main process, but its methods are called
    // by runFuzzingCampaign in the child process.
    // So, we need to pass a "proxy" reporter that writes to process.stdout
    // in a structured way that main.js can parse.

    // A temporary solution is to have the CLI directly output structured JSON
    // for all report functions if an externalReporter is detected,
    // and let main.js parse it.

    // Let's assume for now that cli.js's runFuzzingCampaign will just
    // output JSON strings to process.stdout if `externalReporter` is used.
    // This is the simplest approach given current structure.
    
    // Instead of passing a UIReporter, we will make cli.js emit structured JSON itself
    // when it detects it's being run as a child process for the UI.
    // This requires modifying cli.js to have a way to detect this.

    // For now, let's revert runFuzzingCampaign in cli.js to just console.log
    // and rely on the child_process stdout parsing in main.js to capture these.
    // However, the user explicitly asked for structured UI.
    // So, cli.js must output structured JSON if it's meant for the UI.

    // Let's adjust cli.js to explicitly output JSON for the UI,
    // and main.js will parse that JSON.

    // The current cli.js already has `externalReporter`.
    // The `externalReporter` is the `UIReporter` if one is passed.
    // `runFuzzingCampaign` then uses `reporter.logProgress` etc.
    // So, `UIReporter` needs to stringify.

    // The UIReporter actually needs to be defined in `cli.js` so that it uses
    // `process.stdout.write(JSON.stringify(message))` when `externalReporter` is used.
    // This requires a more substantial refactor of how `externalReporter` works.

    // For now, let's keep the `cli.js` as it is (it uses `reporter.logProgress`),
    // and in `main.js`, interpret any line starting with '{' as JSON.

    const cliPath = path.join(__dirname, '../http2-fuzzer-core/cli.js');
    const args = ['client', options.host, options.port.toString()];

    // Derive CLI flags from selected scenario names
    const cliFlags = options.scenarioNames
        ? getCliFlags(options.scenarioNames)
        : { pingTest: options.pingTest, tlsFuzz: options.tlsFuzz, cveFuzz: options.cveFuzz, generalFuzz: options.generalFuzz };

    if (cliFlags.tlsFuzz) args.push('--tls-fuzz');
    if (cliFlags.cveFuzz) args.push('--cve-fuzz');
    if (cliFlags.generalFuzz) args.push('--general-fuzz');
    if (cliFlags.pingTest) args.push('--ping-test');

    args.push('--rapid-reset-count', String(options.rapidResetCount || 100));
    args.push('--continuation-count', String(options.continuationCount || 50));
    args.push('--general-fuzz-count', String(options.generalFuzzCount || 50));

    // A special argument to tell cli.js to output structured JSON
    args.push('--output-json');

    try {
        fuzzingChildProcess = spawn('node', [cliPath, ...args]);
        console.log(`Spawned child process with PID: ${fuzzingChildProcess.pid}`);
        mainWindow.webContents.send('fuzzing-update', `Spawned fuzzing process (PID: ${fuzzingChildProcess.pid})`);

        let rawOutputBuffer = ''; // Buffer for partial lines from stdout/stderr
        let finalReportBuffer = ''; // To collect the final JSON report

        fuzzingChildProcess.stdout.on('data', (data) => {
            rawOutputBuffer += data.toString();
            let newlineIndex;
            while ((newlineIndex = rawOutputBuffer.indexOf('\n')) !== -1) {
                const line = rawOutputBuffer.substring(0, newlineIndex).trim();
                rawOutputBuffer = rawOutputBuffer.substring(newlineIndex + 1);

                if (line) {
                    try {
                        const parsedMessage = JSON.parse(line);
                        // console.log('Parsed JSON message:', parsedMessage);
                        if (parsedMessage.type === 'progress') {
                            mainWindow.webContents.send('fuzzing-progress', parsedMessage.data);
                        } else if (parsedMessage.type === 'testCase') {
                            mainWindow.webContents.send('fuzzing-test-case', parsedMessage.data);
                        } else if (parsedMessage.type === 'anomaly') {
                            mainWindow.webContents.send('fuzzing-anomaly', parsedMessage.data);
                        } else if (parsedMessage.type === 'crash') {
                            mainWindow.webContents.send('fuzzing-crash', parsedMessage.data);
                        } else if (parsedMessage.type === 'report') {
                            finalReportBuffer = line; // Store the final report
                        } else {
                            mainWindow.webContents.send('fuzzing-update', `[JSON] ${line}`);
                        }
                    } catch (e) {
                        // Not a JSON message, treat as plain text log
                        mainWindow.webContents.send('fuzzing-update', line);
                    }
                }
            }
        });

        fuzzingChildProcess.stderr.on('data', (data) => {
            rawOutputBuffer += data.toString();
            let newlineIndex;
            while ((newlineIndex = rawOutputBuffer.indexOf('\n')) !== -1) {
                const line = rawOutputBuffer.substring(0, newlineIndex).trim();
                rawOutputBuffer = rawOutputBuffer.substring(newlineIndex + 1);
                if (line) {
                    mainWindow.webContents.send('fuzzing-update', `[CHILD-ERROR] ${line}`);
                    console.error(`Child process stderr: ${line}`);
                }
            }
        });


        return new Promise((resolve) => {
            fuzzingChildProcess.on('close', (code) => {
                console.log(`Child process exited with code ${code}`);
                // Flush any remaining buffer content
                if (rawOutputBuffer.trim()) {
                    try {
                        const parsedMessage = JSON.parse(rawOutputBuffer.trim());
                        if (parsedMessage.type === 'report') {
                             finalReportBuffer = rawOutputBuffer.trim();
                        } else {
                            mainWindow.webContents.send('fuzzing-update', `[JSON-FLUSH] ${rawOutputBuffer.trim()}`);
                        }
                    } catch (e) {
                        mainWindow.webContents.send('fuzzing-update', `[FLUSH] ${rawOutputBuffer.trim()}`);
                    }
                }
                
                let finalReport = { summary: { message: `Fuzzing completed with exit code ${code}.` } };
                if (finalReportBuffer) {
                    try {
                        const parsedReport = JSON.parse(finalReportBuffer);
                        if (parsedReport.type === 'report') {
                            finalReport = parsedReport.data;
                        }
                    } catch (e) {
                        console.error('Error parsing final report from child process:', e);
                        mainWindow.webContents.send('fuzzing-update', `Error parsing final report: ${e.message}`);
                    }
                }
                mainWindow.webContents.send('fuzzing-complete', finalReport);
                fuzzingChildProcess = null;
                resolve({ success: true, message: `Fuzzing completed with exit code ${code}.` });
            });

            fuzzingChildProcess.on('error', (err) => {
                console.error('Failed to start child process:', err);
                mainWindow.webContents.send('fuzzing-update', `Failed to start fuzzing process: ${err.message}`);
                mainWindow.webContents.send('fuzzing-complete', { summary: { message: `Fuzzing failed: ${err.message}` } });
                fuzzingChildProcess = null;
                resolve({ success: false, message: err.message });
            });
        });

    } catch (error) {
        console.error('Error spawning fuzzing campaign:', error);
        mainWindow.webContents.send('fuzzing-update', `Error spawning fuzzing: ${error.message}`);
        mainWindow.webContents.send('fuzzing-complete', { summary: { message: `Fuzzing failed to spawn: ${error.message}` } });
        fuzzingChildProcess = null;
        return { success: false, message: error.message };
    }
});

ipcMain.handle('stop-fuzzing', async (event) => {
    if (fuzzingChildProcess) {
        console.log('Attempting to kill fuzzing child process...');
        mainWindow.webContents.send('fuzzing-update', 'Stopping fuzzing process...');
        fuzzingChildProcess.kill('SIGTERM'); // Send termination signal
        // The 'close' event listener will handle the final messaging
        return { success: true, message: 'Stop signal sent to fuzzing process.' };
    } else {
        mainWindow.webContents.send('fuzzing-update', 'No fuzzing process to stop.');
        return { success: false, message: 'No fuzzing process active.' };
    }
});
