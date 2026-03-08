require('dotenv').config();
const express = require('express');
const app = express();
const http = require('http').createServer(app);
const io = require('socket.io')(http, { cors: { origin: "*" } });
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const os = require('os');
const rateLimit = require('express-rate-limit');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');

// --- Configuration ---
app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(cookieParser());

// --- 🔐 Encryption Config ---
const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || 'ChangeThisKeyInYour.envFile!!!!'; // Load from .env
if (!process.env.ENCRYPTION_KEY) console.warn('⚠️ WARNING: ENCRYPTION_KEY not set in .env! Using insecure default.');
const IV_LENGTH = 16; // AES block size

function encrypt(text) {
    let iv = crypto.randomBytes(IV_LENGTH);
    let cipher = crypto.createCipheriv('aes-256-cbc', Buffer.from(ENCRYPTION_KEY), iv);
    let encrypted = cipher.update(text);
    encrypted = Buffer.concat([encrypted, cipher.final()]);
    return iv.toString('hex') + ':' + encrypted.toString('hex');
}

function decrypt(text) {
    let textParts = text.split(':');
    let iv = Buffer.from(textParts.shift(), 'hex');
    let encryptedText = Buffer.from(textParts.join(':'), 'hex');
    let decipher = crypto.createDecipheriv('aes-256-cbc', Buffer.from(ENCRYPTION_KEY), iv);
    let decrypted = decipher.update(encryptedText);
    decrypted = Buffer.concat([decrypted, decipher.final()]);
    return decrypted.toString();
}

// --- 🛠️ Path Management (สำหรับ Electron .exe) ---
const getUserDataPath = () => {
    const appName = 'RestPOS';
    const platform = process.platform;
    if (platform === 'win32') return path.join(process.env.APPDATA, appName);
    if (platform === 'darwin') return path.join(process.env.HOME, 'Library', 'Application Support', appName);
    return path.join(process.env.HOME, '.local/share', appName);
};

const userDataPath = getUserDataPath();
// สร้างโฟลเดอร์ AppData ถ้ายังไม่มี
if (!fs.existsSync(userDataPath)) fs.mkdirSync(userDataPath, { recursive: true });

const publicDir = path.join(__dirname, 'public');
const privateDir = path.join(__dirname, 'private');
const archiveDir = path.join(userDataPath, 'archive'); // 🔥 เก็บ Archive ใน AppData (เขียนได้)
const DB_FILE = path.join(userDataPath, 'database.enc'); // 🔥 เก็บ DB ใน AppData

// สร้างโฟลเดอร์ Archive
if (!fs.existsSync(archiveDir)) fs.mkdirSync(archiveDir, { recursive: true });

// --- 🔒 Security Config ---
const COOKIE_NAME = "pos_auth_token";
const ROLE_COOKIE = "pos_role";
const TABLES_LIST = ["T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8"];

// Helper function
const findUserByPin = (inputPin) => {
    if (!inputPin) return null;
    return db.users.find(u => String(u.pin).trim() === String(inputPin).trim());
};

// Middleware
const checkAuth = (req, res, next) => {
    if (req.cookies[COOKIE_NAME] === 'valid_token') {
        next();
    } else {
        res.redirect(`/login.html?redirect=${req.path.substring(1)}`);
    }
};

const checkAdmin = (req, res, next) => {
    const isLogin = req.cookies[COOKIE_NAME] === 'valid_token';
    const isAdmin = req.cookies[ROLE_COOKIE] === 'admin';

    if (isLogin && isAdmin) {
        next();
    } else if (isLogin) {
        res.status(403).send('<h1>⛔ 403 Access Denied</h1><a href="/admin.html">กลับหน้าหลัก</a>');
    } else {
        res.redirect(`/login.html?redirect=${req.path.substring(1)}`);
    }
};

const apiAdminAuth = (req, res, next) => {
    if (req.cookies[COOKIE_NAME] === 'valid_token' && req.cookies[ROLE_COOKIE] === 'admin') {
        next();
    } else {
        res.status(403).json({ error: "Forbidden: Admin access required" });
    }
};

const orderLimiter = rateLimit({
    windowMs: 1 * 60 * 1000,
    max: 60,
    message: { error: "Too many requests" }
});

const loginLimiter = rateLimit({
    windowMs: 5 * 60 * 1000,
    max: 10,
    message: { error: "Too many login attempts" }
});

// --- 💾 Database System (Encrypted) ---

function loadData() {
    try {
        // กรณีสร้างไฟล์ใหม่
        if (!fs.existsSync(DB_FILE)) {
            let initialTables = {};
            TABLES_LIST.forEach(t => initialTables[t] = { status: 'locked' });

            const initialData = {
                products: [
                    { id: 1, name: "ข้าวกะเพรา", price: 50, category: "food", image: "" },
                    { id: 2, name: "น้ำเปล่า", price: 10, category: "drink", image: "" },
                    { id: 3, name: "ข้าวผัด", price: 50, category: "food", image: "" },
                    { id: 4, name: "โค้ก", price: 15, category: "drink", image: "" }
                ],
                orders: [],
                sales: [],
                tables: initialTables,
                users: [
                    { id: 1, name: "Owner", pin: process.env.DEFAULT_ADMIN_PIN || "000000", role: "admin" },
                    { id: 2, name: "Staff", pin: process.env.DEFAULT_STAFF_PIN || "1234", role: "staff" }
                ]
            };
            // 🔥 เข้ารหัสก่อนบันทึก
            fs.writeFileSync(DB_FILE, encrypt(JSON.stringify(initialData)));
            return initialData;
        }

        // กรณีอ่านไฟล์เดิม (ถอดรหัส)
        const encryptedData = fs.readFileSync(DB_FILE, 'utf8');
        try {
            const decryptedData = decrypt(encryptedData);
            const data = JSON.parse(decryptedData);

            // Migration Check
            if (!data.users) data.users = [{ id: 1, name: "Owner", pin: process.env.DEFAULT_ADMIN_PIN || "000000", role: "admin" }];
            if (!data.sales) data.sales = [];
            return data;
        } catch (e) {
            console.error("Decrypt Failed (File might be plain JSON?):", e);
            // Fallback: ลองอ่านแบบ Plain JSON เผื่อไฟล์เก่า
            return JSON.parse(encryptedData);
        }

    } catch (err) {
        console.error("DB Load Error:", err);
        return { products: [], orders: [], sales: [], tables: {}, users: [] };
    }
}

function saveData(data) {
    try {
        // 🔥 เข้ารหัสก่อนบันทึก
        const encrypted = encrypt(JSON.stringify(data));
        fs.writeFileSync(DB_FILE, encrypted);
    } catch (e) {
        console.error("Save Error:", e);
    }
}

let db = loadData();
console.log(`✅ Server Started. DB: ${DB_FILE}`);

// --- Routes ---
app.use(express.static(publicDir));

app.get('/admin.html', checkAuth, (req, res) => res.sendFile(path.join(privateDir, 'admin.html')));
app.get('/kitchen.html', checkAuth, (req, res) => res.sendFile(path.join(privateDir, 'kitchen.html')));
app.get('/menu_manager.html', checkAdmin, (req, res) => res.sendFile(path.join(privateDir, 'menu_manager.html')));
app.get('/dashboard.html', checkAdmin, (req, res) => res.sendFile(path.join(privateDir, 'dashboard.html')));
app.get('/settings.html', checkAdmin, (req, res) => res.sendFile(path.join(privateDir, 'settings.html')));

// --- API Routes ---

// Login
app.post('/api/login', loginLimiter, (req, res) => {
    const { pin } = req.body;
    const user = findUserByPin(pin);
    if (user) {
        res.cookie(COOKIE_NAME, 'valid_token', { maxAge: 86400000, httpOnly: true });
        res.cookie(ROLE_COOKIE, user.role, { maxAge: 86400000, httpOnly: true });
        res.json({ success: true, role: user.role, name: user.name });
    } else {
        res.status(401).json({ error: "รหัสผิด (Wrong PIN)" });
    }
});

// Logout
app.post('/api/logout', (req, res) => {
    res.clearCookie(COOKIE_NAME);
    res.clearCookie(ROLE_COOKIE);
    res.json({ success: true });
});

// Users Management
app.get('/api/users', apiAdminAuth, (req, res) => res.json(db.users));

app.post('/api/users', apiAdminAuth, (req, res) => {
    const { name, pin, role } = req.body;
    if (!name || !pin || !role) return res.status(400).json({ error: "ข้อมูลไม่ครบ" });
    if (db.users.find(u => u.pin === pin)) return res.status(400).json({ error: "PIN นี้มีคนใช้แล้ว" });

    const newUser = { id: Date.now(), name, pin, role };
    db.users.push(newUser);
    saveData(db);
    res.json({ success: true });
});

app.put('/api/users/:id', apiAdminAuth, (req, res) => {
    const id = parseInt(req.params.id);
    const { name, pin, role } = req.body;
    const idx = db.users.findIndex(u => u.id === id);

    if (idx !== -1) {
        if (pin !== db.users[idx].pin && db.users.find(u => u.pin === pin)) {
            return res.status(400).json({ error: "PIN นี้มีคนใช้แล้ว" });
        }
        db.users[idx] = { ...db.users[idx], name, pin, role };
        saveData(db);
        res.json({ success: true });
    } else res.status(404).json({ error: "User not found" });
});

app.delete('/api/users/:id', apiAdminAuth, (req, res) => {
    const id = parseInt(req.params.id);
    const admins = db.users.filter(u => u.role === 'admin');
    const target = db.users.find(u => u.id === id);

    if (target && target.role === 'admin' && admins.length <= 1) {
        return res.status(400).json({ error: "ไม่สามารถลบ Admin คนสุดท้ายได้" });
    }

    db.users = db.users.filter(u => u.id !== id);
    saveData(db);
    res.json({ success: true });
});

// Product Management
app.get('/api/products', (req, res) => res.json(db.products));

app.post('/api/products', apiAdminAuth, (req, res) => {
    const { name, price, category, image } = req.body;
    if (!name || !price) return res.status(400).json({ error: "ข้อมูลไม่ครบ" });

    const newProduct = {
        id: Date.now(),
        name,
        price: parseFloat(price),
        category: category || 'food',
        image: image || ''
    };
    db.products.push(newProduct);
    saveData(db);
    res.json({ success: true, product: newProduct });
});

app.put('/api/products/:id', apiAdminAuth, (req, res) => {
    const id = parseInt(req.params.id);
    const index = db.products.findIndex(p => p.id === id);
    if (index !== -1) {
        db.products[index] = { ...db.products[index], ...req.body, price: parseFloat(req.body.price) };
        saveData(db);
        res.json({ success: true });
    } else res.status(404).json({ error: "ไม่พบสินค้า" });
});

app.delete('/api/products/:id', apiAdminAuth, (req, res) => {
    const id = parseInt(req.params.id);
    const initialLen = db.products.length;
    db.products = db.products.filter(p => p.id !== id);
    if (db.products.length < initialLen) {
        saveData(db);
        res.json({ success: true });
    } else res.status(404).json({ error: "ไม่พบสินค้า" });
});

// Orders & Tables
app.get('/api/orders', (req, res) => res.json(db.orders));
app.get('/api/table-status/:id', (req, res) => {
    const tableId = req.params.id;
    const tableData = db.tables[tableId] || { status: 'locked' };
    res.json(tableData);
});

app.post('/api/open-table', (req, res) => {
    const { table_no, pin } = req.body;
    const user = findUserByPin(pin);

    if (!user) return res.status(401).json({ error: "รหัสผิด! (Wrong PIN)" });

    if (db.tables[table_no]) {
        db.tables[table_no].status = 'active';
        saveData(db);
        io.emit('table_updated', { table_no, status: 'active' });
        res.json({ success: true, by: user.name });
    } else res.status(400).json({ error: "Table not found" });
});

app.post('/api/orders', orderLimiter, (req, res) => {
    const { table_no, items } = req.body;

    if (!table_no || !items || items.length === 0) return res.status(400).json({ error: "ข้อมูลไม่ถูกต้อง" });
    if (!db.tables[table_no] || db.tables[table_no].status === 'locked') return res.status(403).json({ error: "โต๊ะยังไม่ได้เปิด (Locked)" });

    let serverTotal = 0;
    const cleanItems = items.map(item => {
        const product = db.products.find(p => p.id === item.id);
        if (product) {
            serverTotal += product.price * item.qty;
            return { ...item, price: product.price, name: product.name };
        }
        return item;
    });

    const newOrder = {
        id: Date.now(),
        table_no,
        items: cleanItems,
        total: serverTotal,
        status: 'pending',
        timestamp: new Date().toLocaleString('th-TH')
    };

    if (!Array.isArray(db.orders)) db.orders = [];
    db.orders.push(newOrder);
    db.tables[table_no].status = 'occupied';

    saveData(db);

    io.emit('new_order', newOrder);
    io.emit('table_updated', { table_no, status: 'occupied' });
    io.emit('order_updated', { id: newOrder.id, status: 'pending' });

    res.json({ success: true });
});

app.post('/api/update-order-status', (req, res) => {
    const { id, status } = req.body;
    const order = db.orders.find(o => o.id === id);
    if (order) {
        order.status = status;
        saveData(db);
        io.emit('order_updated', { id, status });
        res.json({ success: true });
    } else res.status(404).json({ error: "Order not found" });
});

app.post('/api/checkout', (req, res) => {
    const { table_no, pin, paymentMethod, amountReceived } = req.body;
    const user = findUserByPin(pin);
    if (!user) return res.status(401).json({ error: "รหัสผิด! (Wrong PIN)" });

    const tableOrders = db.orders.filter(o => o.table_no === table_no);

    if (tableOrders.length > 0) {
        const grandTotal = tableOrders.reduce((sum, o) => sum + o.total, 0);
        const saleRecord = {
            bill_id: `INV-${Date.now()}`,
            table_no,
            orders: tableOrders,
            grand_total: grandTotal,
            payment_method: paymentMethod || 'cash',
            amount_received: amountReceived || grandTotal,
            change: (amountReceived || grandTotal) - grandTotal,
            paid_at: new Date().toISOString(),
            staff_name: user.name
        };

        db.sales.push(saleRecord);
        res.json({ success: true, sale: saleRecord });
    } else {
        res.json({ success: true }); // กรณีเช็คบิลโต๊ะเปล่า (ปิดโต๊ะ)
    }

    db.orders = db.orders.filter(o => o.table_no !== table_no);
    if (db.tables[table_no]) db.tables[table_no].status = 'locked';
    saveData(db);
    io.emit('table_cleared', { table_no });
    io.emit('table_updated', { table_no, status: 'locked' });
});

// 🔥 Archive (เก็บไฟล์ที่ AppData/archive)
app.post('/api/archive', apiAdminAuth, (req, res) => {
    try {
        const { daysToKeep } = req.body;
        const cutoffDate = new Date();
        cutoffDate.setDate(cutoffDate.getDate() - (daysToKeep || 30));

        const oldSales = db.sales.filter(s => new Date(s.paid_at) < cutoffDate);
        const newSales = db.sales.filter(s => new Date(s.paid_at) >= cutoffDate);

        if (oldSales.length === 0) {
            return res.json({ success: true, message: "ไม่มีข้อมูลเก่าให้ล้าง", count: 0 });
        }

        const archiveFileName = `sales-archive-${Date.now()}.json`;
        const archivePath = path.join(archiveDir, archiveFileName);

        // บันทึกไฟล์ Archive (เป็น Plain JSON เพื่อให้เจ้าของร้านอ่านง่าย)
        fs.writeFileSync(archivePath, JSON.stringify(oldSales, null, 2));

        db.sales = newSales;
        saveData(db); // บันทึกไฟล์หลัก (Encrypted)

        res.json({ success: true, message: `ล้างข้อมูลเก่า ${oldSales.length} รายการเรียบร้อย`, filename: archiveFileName });
    } catch (e) {
        console.error(e);
        res.status(500).json({ error: "Archive Failed" });
    }
});

app.get('/api/sales', apiAdminAuth, (req, res) => res.json(db.sales || []));

app.get('/api/ip', (req, res) => {
    const interfaces = os.networkInterfaces();
    let ipAddress = 'localhost';
    for (const name of Object.keys(interfaces)) {
        for (const iface of interfaces[name]) {
            if (iface.family === 'IPv4' && !iface.internal) { ipAddress = iface.address; break; }
        }
    }
    res.json({ ip: ipAddress, port: 3000 });
});

const PORT = 3000;
function startServer() {
    http.listen(PORT, () => {
        console.log(`🚀 POS Server running on port ${PORT}`);
        console.log(`📂 DB Location: ${DB_FILE}`);
    });
}

module.exports = startServer;