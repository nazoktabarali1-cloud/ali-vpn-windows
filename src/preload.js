const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('vpnApi', {
  // Core
  getBootstrap: () => ipcRenderer.invoke('vpn:bootstrap'),
  saveSettings: (settings) => ipcRenderer.invoke('vpn:saveSettings', settings),
  connect: () => ipcRenderer.invoke('vpn:connect'),
  disconnect: () => ipcRenderer.invoke('vpn:disconnect'),
  autoSelectBest: () => ipcRenderer.invoke('vpn:autoBest'),
  setRoutingMode: (mode) => ipcRenderer.invoke('vpn:setMode', mode),
  getProxies: () => ipcRenderer.invoke('vpn:getProxies'),
  selectProxy: (group, name) => ipcRenderer.invoke('vpn:selectProxy', { group, name }),
  testPing: (name) => ipcRenderer.invoke('vpn:testPing', name),
  fetchIp: () => ipcRenderer.invoke('vpn:fetchIp'),
  addSubUrl: (payload) => ipcRenderer.invoke('vpn:addSubUrl', payload),
  importDirect: (payload) => ipcRenderer.invoke('vpn:importDirect', payload),
  selectProfile: (id) => ipcRenderer.invoke('vpn:selectProfile', id),
  deleteProfile: (id) => ipcRenderer.invoke('vpn:deleteProfile', id),
  saveRules: (rules) => ipcRenderer.invoke('vpn:saveRules', rules),
  runDiagnostics: () => ipcRenderer.invoke('vpn:runDiagnostics'),
  getLogs: () => ipcRenderer.invoke('vpn:getLogs'),
  clearLogs: () => ipcRenderer.invoke('vpn:clearLogs'),
  exportBackup: () => ipcRenderer.invoke('vpn:exportBackup'),
  importBackup: (jsonStr) => ipcRenderer.invoke('vpn:importBackup', jsonStr),
  cloudPush: (cfg) => ipcRenderer.invoke('vpn:cloudPush', cfg),
  cloudPull: (cfg) => ipcRenderer.invoke('vpn:cloudPull', cfg),
  saveCloudConfig: (cfg) => ipcRenderer.invoke('vpn:saveCloudConfig', cfg),

  // pro-features.js
  pacStart: () => ipcRenderer.invoke('pro:pacStart'),
  pacStop: () => ipcRenderer.invoke('pro:pacStop'),
  pacStatus: () => ipcRenderer.invoke('pro:pacStatus'),
  trafficSnapshot: () => ipcRenderer.invoke('pro:trafficSnapshot'),
  closeConnection: (id) => ipcRenderer.invoke('pro:closeConn', id),
  closeAllConnections: () => ipcRenderer.invoke('pro:closeAllConns'),
  runBenchmark: (opts) => ipcRenderer.invoke('pro:benchmark', opts),
  encryptBackup: (password) => ipcRenderer.invoke('pro:encryptBackup', password),
  decryptBackup: (payload) => ipcRenderer.invoke('pro:decryptBackup', payload),
  securityAudit: () => ipcRenderer.invoke('pro:securityAudit'),

  // pro-network.js
  tunStatus: () => ipcRenderer.invoke('pro:tunStatus'),
  dnsCheck: () => ipcRenderer.invoke('pro:dnsCheck'),
  listProcesses: () => ipcRenderer.invoke('pro:listProcesses'),
  saveProcessRules: (entries) => ipcRenderer.invoke('pro:saveProcessRules', entries),
  geoStatus: () => ipcRenderer.invoke('pro:geoStatus'),
  geoUpdateAll: () => ipcRenderer.invoke('pro:geoUpdateAll'),

  // pro-utils.js
  lanEndpoints: () => ipcRenderer.invoke('pro:lanEndpoints'),
  usageProjection: () => ipcRenderer.invoke('pro:usageProjection'),
  validateYaml: (yaml) => ipcRenderer.invoke('pro:validateYaml', yaml),
  getPresets: () => ipcRenderer.invoke('pro:getPresets'),
  applyPreset: (id) => ipcRenderer.invoke('pro:applyPreset', id),
  saveHosts: (entries) => ipcRenderer.invoke('pro:saveHosts', entries),
  wifiSsid: () => ipcRenderer.invoke('pro:wifiSsid'),
  analyzeLogs: () => ipcRenderer.invoke('pro:analyzeLogs'),
  sleepTimerStart: (minutes) => ipcRenderer.invoke('pro:sleepStart', minutes),
  sleepTimerCancel: () => ipcRenderer.invoke('pro:sleepCancel'),
  sleepTimerStatus: () => ipcRenderer.invoke('pro:sleepStatus'),
  detectClipboard: (raw) => ipcRenderer.invoke('pro:detectClipboard', raw),

  // pro-extras.js
  toggleFavorite: (id) => ipcRenderer.invoke('pro:toggleFav', id),
  setServerNote: (id, note) => ipcRenderer.invoke('pro:setNote', { id, note }),
  runSpeedTest: () => ipcRenderer.invoke('pro:speedTest'),
  checkCorePorts: () => ipcRenderer.invoke('pro:checkPorts'),
  generateTemplate: (mode) => ipcRenderer.invoke('pro:template', mode),
  sessionSummary: () => ipcRenderer.invoke('pro:sessions'),
  addFirewallRule: () => ipcRenderer.invoke('pro:firewallAllow'),
  systemInfo: () => ipcRenderer.invoke('pro:sysInfo'),

  onState: (cb) => ipcRenderer.on('vpn:state', (_e, data) => cb(data))
});
