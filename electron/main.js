const { app, BrowserWindow, desktopCapturer, ipcMain, screen } = require('electron');
const path = require('path');

let mainWindow = null;

function createBuddyWindow() {
  const { width: screenW, height: screenH } = screen.getPrimaryDisplay().workAreaSize;
  const winWidth = 420;
  const winHeight = 560;

  mainWindow = new BrowserWindow({
    width: winWidth,
    height: winHeight,
    x: screenW - winWidth - 24,
    y: screenH - winHeight - 24,
    frame: false,
    transparent: true,
    alwaysOnTop: true,
    resizable: false,
    hasShadow: false,
    skipTaskbar: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });

  const targetUrl = process.env.SENTINELMAIL_URL || 'http://localhost:3000/?widget=1';
  mainWindow.loadURL(targetUrl);
}

ipcMain.handle('capture-desktop-frame', async () => {
  const sources = await desktopCapturer.getSources({
    types: ['screen'],
    thumbnailSize: { width: 1280, height: 720 },
  });
  if (!sources.length) return null;
  return sources[0].thumbnail.toJPEG(75).toString('base64');
});

app.whenReady().then(() => {
  createBuddyWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createBuddyWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
