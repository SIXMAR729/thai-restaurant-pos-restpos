// main.js
const { app, BrowserWindow } = require('electron');
const startServer = require('./server'); 


startServer();

function createWindow () {
    const win = new BrowserWindow({
        width: 1200,
        height: 800,
        title: "My POS System",
        webPreferences: {
            nodeIntegration: true,
            contextIsolation: false
        }
    });

    // โหลดหน้าเว็บจาก Server ภายในของเรา
    win.loadURL('http://localhost:3000');
    
    // (Optional) เปิด DevTools ไว้แก้บั๊ก 
     //win.webContents.openDevTools();
}

app.whenReady().then(createWindow);

app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
});