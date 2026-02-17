const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('electronAPI', {
  listScenarios: () => ipcRenderer.invoke('list-scenarios'),
  startFuzzing: (options) => ipcRenderer.invoke('start-fuzzing', options),
  stopFuzzing: () => ipcRenderer.invoke('stop-fuzzing'),
  onFuzzingUpdate: (cb) => {
    const listener = (_e, data) => cb(data);
    ipcRenderer.on('fuzzing-update', listener);
    return () => ipcRenderer.removeListener('fuzzing-update', listener);
  },
  onFuzzingProgress: (cb) => {
    const listener = (_e, data) => cb(data);
    ipcRenderer.on('fuzzing-progress', listener);
    return () => ipcRenderer.removeListener('fuzzing-progress', listener);
  },
  onFuzzingTestCase: (cb) => {
    const listener = (_e, data) => cb(data);
    ipcRenderer.on('fuzzing-test-case', listener);
    return () => ipcRenderer.removeListener('fuzzing-test-case', listener);
  },
  onFuzzingAnomaly: (cb) => {
    const listener = (_e, data) => cb(data);
    ipcRenderer.on('fuzzing-anomaly', listener);
    return () => ipcRenderer.removeListener('fuzzing-anomaly', listener);
  },
  onFuzzingCrash: (cb) => {
    const listener = (_e, data) => cb(data);
    ipcRenderer.on('fuzzing-crash', listener);
    return () => ipcRenderer.removeListener('fuzzing-crash', listener);
  },
  onFuzzingComplete: (cb) => {
    const listener = (_e, data) => cb(data);
    ipcRenderer.on('fuzzing-complete', listener);
    return () => ipcRenderer.removeListener('fuzzing-complete', listener);
  },
});
