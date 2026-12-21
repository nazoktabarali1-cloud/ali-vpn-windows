const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('vpnApi', {
  getBootstrap: () => ipcRenderer.invoke('vpn:bootstrap'),
  saveSettings: (settings) => ipcRenderer.invoke('vpn:saveSettings', settings),
  connect: () => ipcRenderer.invoke('vpn:connect'),
  disconnect: () => ipcRenderer.invoke('vpn:disconnect'),
  setRoutingMode: (mode) => ipcRenderer.invoke('vpn:setMode', mode),
  getProxies: () => ipcRenderer.invoke('vpn:getProxies'),
  selectProxy: (group, name) => ipcRenderer.invoke('vpn:selectProxy', { group, name }),
  testPing: (name) => ipcRenderer.invoke('vpn:testPing', name),
  testAllPings: () => ipcRenderer.invoke('vpn:testAllPings'),
  fetchIp: () => ipcRenderer.invoke('vpn:fetchIp'),
  addSubUrl: (payload) => ipcRenderer.invoke('vpn:addSubUrl', payload),
  importDirect: (payload) => ipcRenderer.invoke('vpn:importDirect', payload),
  selectProfile: (id) => ipcRenderer.invoke('vpn:selectProfile', id),
  deleteProfile: (id) => ipcRenderer.invoke('vpn:deleteProfile', id),
  updateProfile: (id) => ipcRenderer.invoke('vpn:updateProfile', id),
  saveRules: (rules) => ipcRenderer.invoke('vpn:saveRules', rules),
  runDiagnostics: () => ipcRenderer.invoke('vpn:runDiagnostics'),
  getLogs: () => ipcRenderer.invoke('vpn:getLogs'),
  clearLogs: () => ipcRenderer.invoke('vpn:clearLogs'),
  exportBackup: () => ipcRenderer.invoke('vpn:exportBackup'),
  importBackup: (jsonStr) => ipcRenderer.invoke('vpn:importBackup', jsonStr),
  cloudPush: (cfg) => ipcRenderer.invoke('vpn:cloudPush', cfg),
  cloudPull: (cfg) => ipcRenderer.invoke('vpn:cloudPull', cfg),
  saveCloudConfig: (cfg) => ipcRenderer.invoke('vpn:saveCloudConfig', cfg),
  onState: (cb) => ipcRenderer.on('vpn:state', (_e, data) => cb(data))
});
