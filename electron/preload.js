const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('electronBuddy', {
  isElectron: true,
  captureDesktopFrame: () => ipcRenderer.invoke('capture-desktop-frame'),
});
