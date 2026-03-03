const mongoose = require("mongoose");
require("dotenv").config();
const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");

const app = express();
const PORT = process.env.PORT || 3500;
const DB_URL = process.env.DB_URL;

const GATEWAY_TOKEN = process.env.GATEWAY_TOKEN || "";

// Middleware
app.use(cors());
app.use(express.json());

/* =========================
   ALARM SCHEMA
========================= */
const AlarmSchema = new mongoose.Schema({
  type: String,
  message: String,
  severity: String, // 'high', 'medium', 'low'
  timestamp: { type: Date, default: Date.now }
});
const Alarm = mongoose.model("Alarm", AlarmSchema);

/* =========================
   IN-MEMORY VFD STATE
========================= */
let vfdState = {
  driveStatus: "STOPPED",
  frequency: 0,
  motorCurrent: 0,
  mode: "MANUAL",
  electricalValues: {
    voltage: 0,
    power: 0,
    load: 0
  },
  alerts: [],
  gatewayConnected: false,
  lastReset: null,
  timestamp: null
};
let lastGatewayPing = 0;
let pendingReset = { active: false, timestamp: null };
let pendingCommand = { type: null, speedReference: null, timestamp: null };

/* =========================
   AUTH (User - JWT)
========================= */
function signToken(payload) {
  return jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: "8h" });
}

function requireUserAuth(req, res, next) {
  try {
    const auth = req.headers.authorization;
    if (!auth || !auth.startsWith("Bearer ")) {
      return res.status(401).json({ success: false, message: "Missing token" });
    }
    const token = auth.split(" ")[1];
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ success: false, message: "Invalid/expired token" });
  }
}

app.post("/api/login", (req, res) => {
  const { username, password } = req.body;
  const ADMIN_USER = process.env.ADMIN_USER;
  const ADMIN_PASS = process.env.ADMIN_PASS;

  if (!ADMIN_USER || !ADMIN_PASS || !process.env.JWT_SECRET) {
    return res.status(500).json({
      success: false,
      message: "Server auth not configured (check .env)"
    });
  }
  if (username === ADMIN_USER && password === ADMIN_PASS) {
    const token = signToken({ username, role: "admin" });
    return res.json({
      success: true,
      message: "Login successful",
      token,
      user: { username, role: "admin" }
    });
  }
  return res.status(401).json({ success: false, message: "Invalid credentials" });
});

/* =========================
   AUTH (Gateway)
========================= */
function requireGatewayAuth(req, res, next) {
  const auth = req.headers.authorization || "";
  console.log("Gateway auth attempt:", auth ? "Has auth header" : "No auth header");
  if (!auth.startsWith("Bearer ")) {
    console.log("Gateway auth failed: No Bearer prefix");
    return res.status(401).json({ error: "Unauthorized" });
  }
  const token = auth.split(" ")[1];
  if (token !== GATEWAY_TOKEN) {
    console.log("Gateway auth failed: Token mismatch");
    return res.status(403).json({ error: "Forbidden" });
  }
  console.log("Gateway auth successful");
  return next();
}

/* =========================
   GATEWAY INGEST ROUTES
========================= */

// Gateway pushes full VFD state
app.post("/api/gateway/state", requireGatewayAuth, (req, res) => {
  console.log("Gateway state received:", req.body);
  vfdState = { ...vfdState, ...req.body, timestamp: new Date().toISOString() };
  lastGatewayPing = Date.now();
  vfdState.gatewayConnected = true;
  console.log("VFD state updated, lastGatewayPing:", lastGatewayPing);
  return res.json({ success: true });
});

// Gateway pushes an alarm
app.post("/api/gateway/alarm", requireGatewayAuth, async (req, res) => {
  try {
    const { type, message, severity } = req.body;
    const alarm = new Alarm({ type, message, severity });
    await alarm.save();
    return res.json({ success: true });
  } catch (err) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

/* =========================
   USER API ROUTES
========================= */

// Get dashboard data (served from in-memory VFD state)
app.get("/api/dashboard-data", (req, res) => {
  const connected = Date.now() - lastGatewayPing < 15000;
  
  // Reset all values to zero if gateway is disconnected
  if (!connected) {
    vfdState = {
      driveStatus: "STOPPED",
      frequency: 0,
      motorCurrent: 0,
      mode: "MANUAL",
      electricalValues: {
        voltage: 0,
        power: 0,
        load: 0
      },
      alerts: [],
      gatewayConnected: false,
      lastReset: vfdState.lastReset,
      timestamp: null
    };
  }
  
  res.json({
    ...vfdState,
    gatewayConnected: connected
  });
});


// Send a drive command (START / STOP / SPEED) — no DB, in-memory only
app.post("/api/command", (req, res) => {
  const { type, speedReference } = req.body;
  if (!type || !['START', 'STOP', 'SPEED'].includes(type)) {
    return res.status(400).json({ success: false, message: "Invalid command type. Use START, STOP, or SPEED." });
  }
  if (type === 'SPEED' && (speedReference === undefined || speedReference === null)) {
    return res.status(400).json({ success: false, message: "speedReference is required for SPEED command." });
  }
  pendingCommand = {
    type,
    speedReference: type === 'SPEED' ? speedReference : null,
    timestamp: new Date().toISOString()
  };
  console.log(`Command queued: ${type}`, pendingCommand);
  return res.json({ success: true, message: `${type} command queued. Gateway will process shortly.`, command: pendingCommand });
});

// Gateway polls this to check for pending drive commands
app.get("/api/command-status", requireGatewayAuth, (req, res) => {
  res.json({ ...pendingCommand });
});

// Gateway clears the command after processing
app.post("/api/command-status/clear", requireGatewayAuth, (req, res) => {
  pendingCommand = { type: null, speedReference: null, timestamp: null };
  res.json({ success: true });
});

// Queue a fault reset (gateway will pick it up via /api/reset-status)
app.post("/api/reset", async (req, res) => {
  try {
    pendingReset = { active: true, timestamp: new Date().toISOString() };
    const alarm = new Alarm({
      type: "System Reset",
      message: "VFD fault reset requested",
      severity: "low"
    });
    await alarm.save();
    return res.json({
      success: true,
      message: "Reset queued. Gateway will process shortly.",
      timestamp: pendingReset.timestamp
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

// Gateway polls this to check for pending resets
app.get("/api/reset-status", requireGatewayAuth, (req, res) => {
  res.json({ ...pendingReset });
});

// Clear pending reset after gateway processes it
app.post("/api/reset-status/clear", requireGatewayAuth, (req, res) => {
  pendingReset = { active: false, timestamp: null };
  res.json({ success: true });
});

// Get all alarms from database
app.get("/api/alarms", async (req, res) => {
  try {
    const alarms = await Alarm.find().sort({ timestamp: -1 }).limit(20);
    res.json(alarms);
  } catch (error) {
    res.status(500).json({ error: "Failed to fetch alarms" });
  }
});



/* =========================
   CONNECT TO DATABASE
========================= */
mongoose
  .connect(DB_URL)
  .then(() => {
    console.log("Connected to MongoDB");
    app.listen(PORT, () => {
      console.log(`General Dashboard Backend running on port ${PORT}`);
      console.log(`API available at http://localhost:${PORT}/api/dashboard-data`);
    });
  })
  .catch((err) => {
    console.error("MongoDB connection error:", err);
    console.log("Starting server without database...");
    app.listen(PORT, () => {
      console.log(`General Dashboard Backend running on port ${PORT} (No DB)`);
    });
  });
