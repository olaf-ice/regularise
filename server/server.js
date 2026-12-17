require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const axios = require('axios');
const qrcode = require('qrcode');
const multer = require('multer');
const fs = require('fs');
const { v4: uuidv4 } = require('uuid');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { body, validationResult } = require('express-validator');
const dbHelpers = require('./db');
const crypto = require('crypto');

// ── In-Memory Emergency Session Store ───────────────────────────────────────
// Sessions expire after 6 hours and are purged automatically.
const emergencySessions = new Map();
const SESSION_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours

function generateSessionId() {
    const digits = crypto.randomInt(100000, 999999);
    return `MV-EMG-${digits}`;
}

function purgeExpiredSessions() {
    const now = Date.now();
    for (const [id, session] of emergencySessions.entries()) {
        if (now - new Date(session.createdAt).getTime() > SESSION_TTL_MS) {
            emergencySessions.delete(id);
        }
    }
}
// Purge every 30 minutes
setInterval(purgeExpiredSessions, 30 * 60 * 1000);

const app = express();
app.set('trust proxy', 1); // Trust first-hop reverse proxy (Render load balancer) for real client IP extraction
app.disable('x-powered-by');

// Load critical secrets from environment variables. If missing, the app will abort on startup.
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.error('❌ Fatal: JWT_SECRET environment variable is not set. Exiting.');
  process.exit(1);
}

// Ensure critical security configuration in production
const IS_PRODUCTION = process.env.NODE_ENV === 'production';
if (IS_PRODUCTION) {
  if (!process.env.ENCRYPTION_KEY || process.env.ENCRYPTION_KEY.length !== 64) {
    console.error('❌ [SECURITY] Fatal: ENCRYPTION_KEY environment variable is missing or invalid in production.');
    process.exit(1);
  }
  if (!process.env.ADMIN_PASSWORD_HASH && (!process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD === 'adminpass123')) {
    console.error('⚠️ [SECURITY] ADMIN_PASSWORD or ADMIN_PASSWORD_HASH must be securely configured in production.');
  }
}

// ── Phone Masking & Privacy Helper ──────────────────────────────────────────
function maskPhoneNumber(p) {
    if (!p || p.length < 6) return '---';
    const s = String(p).trim();
    return s.slice(0, 4) + ' *** ' + s.slice(-4);
}

// ── QR Security & Anti-Screenshot Tokens ────────────────────────────────────
function generateQrToken(riderId, timestamp) {
    return crypto.createHmac('sha256', JWT_SECRET)
                 .update(`${riderId}:${timestamp}`)
                 .digest('hex')
                 .substring(0, 16);
}

function generateCardCvv(riderId) {
    const hash = crypto.createHmac('sha256', JWT_SECRET)
                       .update(`cvv:${riderId}`)
                       .digest('hex')
                       .toUpperCase();
    return `SEC-${hash.substring(0, 3)}`;
}

// ── IP & Geolocation Tracing Helpers ────────────────────────────────────────
const ipLocationCache = new Map();
const coordLocationCache = new Map();

async function traceIpToLocation(ip) {
    if (!ip) return 'Unknown Location';
    const cleanIp = String(ip).trim().replace(/^::ffff:/, '');
    
    if (['127.0.0.1', '::1', 'localhost'].includes(cleanIp) || 
        cleanIp.startsWith('192.168.') || 
        cleanIp.startsWith('10.') || 
        /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(cleanIp)) {
        return 'Local Network (Dev / Internal)';
    }

    if (ipLocationCache.has(cleanIp)) {
        return ipLocationCache.get(cleanIp);
    }

    try {
        const response = await axios.get(`http://ip-api.com/json/${cleanIp}?fields=status,message,country,regionName,city,district,zip,lat,lon`, {
            timeout: 3000,
            headers: { 'User-Agent': 'MyVault-Emergency-Service/1.0' }
        });

        if (response.data && response.data.status === 'success') {
            const parts = [
                response.data.district,
                response.data.city,
                response.data.regionName,
                response.data.country
            ].filter(Boolean);
            const locationName = parts.length > 0 ? parts.join(', ') : `${response.data.city || 'Unknown'}, ${response.data.country || ''}`;
            ipLocationCache.set(cleanIp, locationName);
            return locationName;
        }
    } catch (_) {}

    try {
        const fbRes = await axios.get(`https://ipwho.is/${cleanIp}`, {
            timeout: 3000,
            headers: { 'User-Agent': 'MyVault-Emergency-Service/1.0' }
        });
        if (fbRes.data && fbRes.data.success) {
            const parts = [
                fbRes.data.city,
                fbRes.data.region,
                fbRes.data.country
            ].filter(Boolean);
            const locName = parts.join(', ');
            ipLocationCache.set(cleanIp, locName);
            return locName;
        }
    } catch (_) {}

    return 'Traced Network Location';
}

async function reverseGeocodeCoords(lat, lng) {
    if (!lat || !lng) return null;
    const key = `${Number(lat).toFixed(4)},${Number(lng).toFixed(4)}`;
    if (coordLocationCache.has(key)) {
        return coordLocationCache.get(key);
    }

    try {
        const response = await axios.get(
            `https://nominatim.openstreetmap.org/reverse?format=json&lat=${lat}&lon=${lng}&zoom=18&addressdetails=1`,
            {
                timeout: 4000,
                headers: { 'User-Agent': 'MyVault-Emergency-Service/1.0 (emergency@myvault.com.ng)' }
            }
        );
        if (response.data && response.data.address) {
            const addr = response.data.address;
            const road = addr.road || addr.pedestrian || addr.street || '';
            const neighbourhood = addr.neighbourhood || addr.suburb || addr.residential || '';
            const city = addr.city || addr.town || addr.municipality || addr.county || '';
            const state = addr.state || '';
            const country = addr.country || '';

            const parts = [road, neighbourhood, city, state, country].filter(Boolean);
            const exactName = parts.length > 0 ? parts.join(', ') : (response.data.display_name ? response.data.display_name.split(',').slice(0, 4).join(',').trim() : `${lat}, ${lng}`);
            coordLocationCache.set(key, exactName);
            return exactName;
        }
    } catch (e) {
        console.warn('[GEOCODE] Reverse geocode error:', e.message);
    }

    return null;
}

const PORT = process.env.PORT || 3001;
let adminTokenVersion = 0;

// Persistence Configuration for Render
const DATA_DIR = IS_PRODUCTION ? '/data' : __dirname;
const RIDERS_FILE = path.join(DATA_DIR, 'riders.json');
const UPLOADS_DIR = IS_PRODUCTION ? path.join('/data', 'uploads') : path.join(__dirname, '../public/uploads');

// Ensure directories exist
if (!fs.existsSync(path.dirname(RIDERS_FILE))) fs.mkdirSync(path.dirname(RIDERS_FILE), { recursive: true });
if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });
if (!fs.existsSync(path.join(__dirname, '../public/uploads'))) fs.mkdirSync(path.join(__dirname, '../public/uploads'), { recursive: true });

// Lock down SQLite database permissions (POSIX/Render)
try {
    const dbFile = path.join(DATA_DIR, 'riders.db');
    if (fs.existsSync(dbFile) && process.platform !== 'win32') {
        fs.chmodSync(dbFile, 0o600);
    }
} catch (e) {
    console.warn('[SECURITY] Database permission notice:', e.message);
}

// Security Middleware: Helmet with customized Content Security Policy
// Security Middleware: Helmet with customized Content Security Policy and HSTS
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: [
                "'self'",
                "'unsafe-inline'",
                "https://js.paystack.co",
                "https://checkout.paystack.com",
                "https://cdn.jsdelivr.net",
                "https://cdn.tailwindcss.com",
                "https://cdnjs.cloudflare.com"
            ],
            scriptSrcAttr: ["'unsafe-inline'"],
            styleSrc: [
                "'self'",
                "'unsafe-inline'",
                "https://cdnjs.cloudflare.com"
            ],
            fontSrc: [
                "'self'",
                "data:"
            ],
            imgSrc: [
                "'self'",
                "data:",
                "blob:",
                "https:"
            ],
            connectSrc: [
                "'self'",
                "https://api.paystack.co",
                "https://checkout.paystack.com",
                "https://standard.paystack.co",
                "https://nominatim.openstreetmap.org",
                "https://api.allorigins.win",
                "https://overpass-api.de",
                "https://overpass.kumi.systems",
                "https://lz4.overpass-api.de"
            ],
            frameSrc: [
                "'self'",
                "https://js.paystack.co",
                "https://checkout.paystack.com",
                "https://standard.paystack.co",
                "https://docs.google.com",
                "https://forms.gle"
            ],
            objectSrc: ["'none'"],
            baseUri: ["'self'"],
            formAction: ["'self'", "https://api.paystack.co", "https://checkout.paystack.com", "https://docs.google.com"]
        }
    },
    hsts: {
        maxAge: 31536000,
        includeSubDomains: true,
        preload: true
    },
    crossOriginEmbedderPolicy: false,
    crossOriginResourcePolicy: { policy: "cross-origin" }
}));

// Permissions-Policy Header Middleware
app.use((req, res, next) => {
    res.setHeader(
        'Permissions-Policy',
        'camera=(self), microphone=(), geolocation=(self), payment=(self "https://js.paystack.co"), interest-cohort=()'
    );
    next();
});

// Restrict CORS: Allow only trusted origins and safe HTTP methods (GET, POST, OPTIONS)
const allowedOrigins = [
    'https://myvault.com.ng',
    'https://www.myvault.com.ng',
    'http://localhost:3000',
    'http://127.0.0.1:3000',
    'http://localhost:3001',
    'http://127.0.0.1:3001',
    'http://localhost:5000'
];

app.use(cors({
    origin: function (origin, callback) {
        // Allow requests with no origin (like mobile apps, curl, server-to-server, or same-origin)
        if (!origin || allowedOrigins.includes(origin)) {
            callback(null, true);
        } else {
            callback(null, false);
        }
    },
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With', 'Accept', 'X-Vault-Client'],
    credentials: true,
    maxAge: 86400
}));

// Capture raw body for secure webhook signature validation
app.use(express.json({
    verify: (req, res, buf) => {
        req.rawBody = buf;
    }
}));
app.use(express.urlencoded({ extended: true }));

// ── Real Client IP Extraction Helper (Cloudflare + Reverse Proxy Aware) ─────
function getClientIp(req) {
    const cf = req.headers['cf-connecting-ip'];
    if (cf) return String(cf).trim();
    const xff = req.headers['x-forwarded-for'];
    if (xff) {
        return xff.split(',')[0].trim();
    }
    return req.ip || req.socket?.remoteAddress || '';
}

// ── Global Flood Shield (L7 DDoS & Rapid Flooding Mitigation) ───────────────
// Protects ALL routes (including root /, HTML templates, static files, and APIs) from traffic storms
const globalFloodLimiter = rateLimit({
    windowMs: 60 * 1000, // 1-minute window
    max: 120, // Max 120 requests/min per IP (2 req/sec avg is plenty for human navigation)
    keyGenerator: (req) => getClientIp(req),
    standardHeaders: true,
    legacyHeaders: false,
    skip: (req) => {
        // Exempt Paystack webhook callbacks from rate limiting
        return req.path.startsWith('/api/webhook/') || req.path === '/api/payment/webhook';
    },
    handler: (req, res) => {
        const clientIp = getClientIp(req);
        console.warn(`[DDoS SHIELD] IP=${clientIp} exceeded global flood limit on "${req.originalUrl}". Throttling.`);
        recordProbeStrike(clientIp, `FLOOD: ${req.originalUrl}`);
        res.status(429).json({
            success: false,
            code: 'RATE_LIMIT_EXCEEDED',
            message: 'Too many requests. Traffic rate limit exceeded. Please wait a minute.'
        });
    }
});

// ── Ironclad Sensitive File & Environment Shield with Automated Attacker Ban ──
// Completely denies HTTP/HTTPS requests probing .env, dotfiles, internal configs, databases, or source code.
// Automatically tracks malicious reconnaissance attempts and bans repeat offenders.
const probeStrikeTracker = new Map();
const bannedProbeIps = new Map();
const BAN_DURATION_MS = 60 * 60 * 1000; // 1-hour ban for repeat probe attempts
const STRIKE_WINDOW_MS = 10 * 60 * 1000; // 10 minutes strike tracking window

// Purge expired strikes and bans periodically (every 10 minutes)
setInterval(() => {
    const now = Date.now();
    for (const [ip, expiry] of bannedProbeIps.entries()) {
        if (now > expiry) bannedProbeIps.delete(ip);
    }
    for (const [ip, data] of probeStrikeTracker.entries()) {
        if (now - data.firstStrike > STRIKE_WINDOW_MS) probeStrikeTracker.delete(ip);
    }
}, 10 * 60 * 1000);

// 1. Any dotfile probe (e.g. /.env, /.git, /.aws, /.ssh, /.svn, /.vscode, /.DS_Store)
//    Exempts only standard /.well-known/ endpoints (e.g. security.txt)
const DOTFILE_PROBE_PATTERN = /(?:^|[\\/])\.(?!well-known(?:[\\/]|$))[a-zA-Z0-9_.-]+/i;

// 2. Sensitive configuration files, databases, source files, and archives
const SENSITIVE_FILE_PATTERN = /(\.env|\.git|\.sqlite|\.db|package\.json|package-lock\.json|riders\.json|database\.json|tsconfig\.json|composer\.(json|lock)|dockerfile|docker-compose|render\.ya?ml|server\.js|build\.js|\.(sqlite3?|db|sql|backup|bak|pem|key|cert|crt|pfx|p12|conf|cfg|ini|yaml|yml|toml|log|tar|gz|tgz|zip|7z|rar))$/i;

// 3. Automated CMS / vulnerability scanners targeting non-existent PHP/ASP/JSP backends
const BOT_EXPLOIT_PATTERN = /(\b(wp-admin|wp-content|wp-includes|wp-login|xmlrpc|phpmyadmin|pma|adminer|actuator|_profiler|telescope)\b|\.(php|asp|aspx|jsp|cgi)$)/i;

function recordProbeStrike(clientIp, targetUrl) {
    if (!clientIp) return;
    const now = Date.now();
    let tracker = probeStrikeTracker.get(clientIp);
    if (!tracker || (now - tracker.firstStrike > STRIKE_WINDOW_MS)) {
        tracker = { count: 1, firstStrike: now };
    } else {
        tracker.count += 1;
    }
    probeStrikeTracker.set(clientIp, tracker);

    // Enact temporary ban after 2 suspicious reconnaissance/flood attempts
    if (tracker.count >= 2) {
        bannedProbeIps.set(clientIp, now + BAN_DURATION_MS);
        probeStrikeTracker.delete(clientIp);
        console.warn(`[SECURITY SHIELD] Enacted 1-hour automated ban for IP=${clientIp} after repeated reconnaissance/flood spikes (last target: "${targetUrl}").`);
    }
}

// Apply Global Flood Shield across all incoming requests
app.use(globalFloodLimiter);

app.use((req, res, next) => {
    const clientIp = getClientIp(req);

    // 0. Sever connections from currently banned scanner/flood IPs immediately to preserve server memory & CPU
    const banExpiry = bannedProbeIps.get(clientIp);
    if (banExpiry) {
        if (Date.now() < banExpiry) {
            req.socket?.destroy();
            return;
        }
        bannedProbeIps.delete(clientIp);
    }

    let rawPath = '';
    let origUrl = '';
    try {
        rawPath = decodeURIComponent(req.path || req.url || '').toLowerCase();
        origUrl = decodeURIComponent(req.originalUrl || '').toLowerCase();
    } catch {
        rawPath = (req.path || req.url || '').toLowerCase();
        origUrl = (req.originalUrl || '').toLowerCase();
    }

    const pathOnly = rawPath.split('?')[0];
    const origPathOnly = origUrl.split('?')[0];

    // 1. Immediately block any request attempting to probe dotfiles, .env, or sensitive configuration
    if (DOTFILE_PROBE_PATTERN.test(pathOnly) || DOTFILE_PROBE_PATTERN.test(origPathOnly) ||
        SENSITIVE_FILE_PATTERN.test(pathOnly) || SENSITIVE_FILE_PATTERN.test(origPathOnly) ||
        BOT_EXPLOIT_PATTERN.test(pathOnly) || BOT_EXPLOIT_PATTERN.test(origPathOnly)) {
        console.warn(`[SECURITY ALERT] Blocked probe for sensitive configuration file: "${req.originalUrl}" IP=${clientIp}`);
        recordProbeStrike(clientIp, req.originalUrl);
        return res.status(403).json({
            success: false,
            code: 'FORBIDDEN_FILE_ACCESS',
            message: 'Access Denied: Requested configuration resource is strictly confidential.'
        });
    }

    // 2. Reject directory traversal attempts (../, ..\, %2e%2e)
    if (/\.\.[\/\\]/.test(pathOnly) || /\.\.[\/\\]/.test(origPathOnly) || req.url.includes('..')) {
        console.warn(`[SECURITY ALERT] Blocked directory traversal attempt: "${req.url}" IP=${clientIp}`);
        recordProbeStrike(clientIp, req.url);
        return res.status(403).json({
            success: false,
            code: 'TRAVERSAL_DETECTED',
            message: 'Access Denied: Path traversal detected.'
        });
    }

    next();
});

// ── Anti-Automation & Direct Script Blocker ("Anti-Bot / Anti-CLI Shield") ──
// Strictly blocks command-line tools (curl, wget, python, etc.), headless scrapers,
// automated Linux/CLI scripts, and unauthorized raw API mutations.
const SCRIPT_USER_AGENT_PATTERN = /(curl|wget|python|aiohttp|httpx|httpie|go-http-client|libwww-perl|node-fetch|axios|urllib|postmanruntime|insomnia|scrapy|phantomjs|headlesschrome|zgrab|censys|shodan|nmap|nikto|sqlmap|masscan|powershell|dirbuster|gobuster|ffuf|nuclei|wpscan|hydra)/i;

app.use((req, res, next) => {
    // 1. Webhook exemption: Paystack webhooks use server-to-server POST with HMAC signature
    if (req.path.startsWith('/api/webhook/') || req.path === '/api/payment/webhook') {
        return next();
    }

    const ua = (req.headers['user-agent'] || '').trim();
    const clientIp = getClientIp(req);

    // 2. Block known automated command-line and scripting tools across all routes
    if (SCRIPT_USER_AGENT_PATTERN.test(ua)) {
        console.warn(`[SECURITY SHIELD] Blocked automated CLI tool: UA="${ua}" IP=${clientIp} Path=${req.path}`);
        return res.status(403).json({
            success: false,
            code: 'AUTOMATED_CLIENT_BLOCKED',
            message: 'Access Denied: Direct command-line and automated script execution is strictly prohibited.'
        });
    }

    // 3. For state-modifying API endpoints (POST, PUT, DELETE, PATCH):
    const isMutation = ['POST', 'PUT', 'DELETE', 'PATCH'].includes(req.method);
    const isApiRoute = req.path.startsWith('/api/');

    if (isApiRoute && isMutation) {
        // Enforce valid browser-like User-Agent (minimum 15 characters, reject empty/short/generic)
        if (!ua || ua.length < 15) {
            console.warn(`[SECURITY SHIELD] Blocked mutation with missing/short UA: "${ua}" IP=${clientIp} Path=${req.path}`);
            return res.status(403).json({
                success: false,
                code: 'INVALID_CLIENT_ENVIRONMENT',
                message: 'Access Denied: Incompatible client environment.'
            });
        }

        // Sensitive public mutation endpoints requiring browser origin and client application attestation
        const sensitiveBrowserEndpoints = [
            '/api/register',
            '/api/rider/login',
            '/api/rider/reset-pin',
            '/api/rider/verify-otp',
            '/api/rider/forgot-pin',
            '/api/rider/change-pin'
        ];
        const isEmergencyBreakglass = req.path.startsWith('/api/emergency/') && 
            (req.path.endsWith('/unlock') || req.path.endsWith('/breakglass'));
        const isProfileUnlock = req.path.startsWith('/api/verify/') && req.path.endsWith('/unlock');

        if (sensitiveBrowserEndpoints.includes(req.path) || isEmergencyBreakglass || isProfileUnlock) {
            const origin = req.headers['origin'] || '';
            const referer = req.headers['referer'] || '';
            const clientHeader = req.headers['x-vault-client'];

            // Must originate from an authorized domain (or localhost in dev)
            const isOriginValid = allowedOrigins.some(ao => origin.startsWith(ao) || referer.startsWith(ao));
            
            if (!isOriginValid && IS_PRODUCTION) {
                console.warn(`[SECURITY SHIELD] Blocked untrusted Origin/Referer: origin="${origin}" referer="${referer}" IP=${clientIp} Path=${req.path}`);
                return res.status(403).json({
                    success: false,
                    code: 'UNTRUSTED_ORIGIN',
                    message: 'Access Denied: Cross-origin or non-browser submission prohibited.'
                });
            }

            // Client application attestation header check
            if (clientHeader !== 'MyVault-Web-App') {
                console.warn(`[SECURITY SHIELD] Missing or invalid X-Vault-Client header: IP=${clientIp} Path=${req.path}`);
                return res.status(403).json({
                    success: false,
                    code: 'MISSING_CLIENT_SIGNATURE',
                    message: 'Access Denied: Request must originate from the official MyVault application.'
                });
            }
        }
    }

    next();
});

// ── Cookie Helpers (Keep tokens out of insecure browser localStorage) ───────
function getCookie(req, name) {
    if (!req.headers.cookie) return null;
    const match = req.headers.cookie.match(new RegExp('(?:^|;\\s*)' + name + '=([^;]*)'));
    return match ? decodeURIComponent(match[1]) : null;
}

function setAuthCookie(res, name, token, maxAgeMs) {
    const isProd = process.env.NODE_ENV === 'production';
    const cookieParts = [
        `${name}=${encodeURIComponent(token)}`,
        'HttpOnly',
        'Path=/',
        `Max-Age=${Math.floor(maxAgeMs / 1000)}`,
        'SameSite=Strict'
    ];
    if (isProd) cookieParts.push('Secure');
    res.append('Set-Cookie', cookieParts.join('; '));
}

function clearAuthCookies(res) {
    const isProd = process.env.NODE_ENV === 'production';
    ['auth_token', 'admin_token'].forEach(name => {
        const parts = [
            `${name}=`,
            'HttpOnly',
            'Path=/',
            'Max-Age=0',
            'SameSite=Strict'
        ];
        if (isProd) parts.push('Secure');
        res.append('Set-Cookie', parts.join('; '));
    });
}

function extractToken(req, preferredCookie = 'auth_token') {
    const authHeader = req.headers['authorization'];
    if (authHeader && authHeader.startsWith('Bearer ')) {
        const hToken = authHeader.split(' ')[1];
        if (hToken && hToken !== 'null' && hToken !== 'undefined' && hToken.trim() !== '') {
            return hToken;
        }
    }
    return getCookie(req, preferredCookie) || getCookie(req, 'admin_token') || getCookie(req, 'auth_token');
}

function getAuthTokens(req, preferredCookie = 'auth_token') {
    const tokens = [];
    const authHeader = req.headers['authorization'];
    if (authHeader && authHeader.startsWith('Bearer ')) {
        const hToken = authHeader.split(' ')[1];
        if (hToken && hToken !== 'null' && hToken !== 'undefined' && hToken.trim() !== '') {
            tokens.push(hToken);
        }
    }
    const pref = getCookie(req, preferredCookie);
    if (pref && !tokens.includes(pref)) tokens.push(pref);
    const adminCook = getCookie(req, 'admin_token');
    if (adminCook && !tokens.includes(adminCook)) tokens.push(adminCook);
    const authCook = getCookie(req, 'auth_token');
    if (authCook && !tokens.includes(authCook)) tokens.push(authCook);
    return tokens;
}

// ── Granular Rate Limiters (Bound to Real Client IP) ────────────────────────
const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 1000, // Generous limit for normal users, mobile scans, and dashboard polling
    keyGenerator: (req) => getClientIp(req),
    skip: (req) => req.path === '/api/admin/login' || Boolean(extractToken(req, 'admin_token')),
    message: { success: false, message: 'Too many requests, please try again later.' }
});

const registrationLimiter = rateLimit({
    windowMs: 60 * 60 * 1000, // 1 hour window
    max: 5, // max 5 registrations per hour per real IP
    keyGenerator: (req) => getClientIp(req),
    message: { success: false, message: 'Registration limit reached for this network. Please wait an hour.' }
});

const breakglassLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5, // max 5 emergency clinical unlock requests per 15 mins per IP
    keyGenerator: (req) => getClientIp(req),
    message: { success: false, message: 'Too many emergency unlock attempts. Please wait 15 minutes.' }
});

const emergencyGpsLimiter = rateLimit({
    windowMs: 5 * 60 * 1000,
    max: 10, // max 10 GPS updates per 5 minutes per IP
    keyGenerator: (req) => getClientIp(req),
    message: { success: false, message: 'Too many location updates. Please wait.' }
});

const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 15,
    keyGenerator: (req) => getClientIp(req),
    skipSuccessfulRequests: true,
    message: { success: false, message: 'Too many authentication attempts, please try again later.' }
});

const adminAuthLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 20, // max 20 login attempts per 15 mins per IP
    skipSuccessfulRequests: true, // successful logins do not count toward rate limit
    keyGenerator: (req) => getClientIp(req),
    message: { success: false, message: 'Too many admin authentication attempts. Please wait 15 minutes.' }
});

const otpRequestLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 3,
    keyGenerator: (req) => getClientIp(req),
    message: { success: false, message: 'Too many OTP requests. Please wait 15 minutes.' }
});

const otpVerifyLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    keyGenerator: (req) => getClientIp(req),
    message: { success: false, message: 'Too many OTP verification attempts. Please wait 15 minutes.' }
});

const paymentVerifyLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 15,
    keyGenerator: (req) => getClientIp(req),
    message: { success: false, message: 'Payment verification limit reached. Please wait.' }
});

const verifyLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 30, // max 30 verification lookups per 15 mins per IP (prevents scraping/enumeration)
    keyGenerator: (req) => getClientIp(req),
    message: { success: false, message: 'Too many verification lookups from this network. Please wait 15 minutes.' }
});

// Apply general rate limiter to all API routes
app.use('/api/', apiLimiter);

// ── Authentication & Authorization Middlewares ──────────────────────────────
function authenticateToken(req, res, next) {
    const tokens = getAuthTokens(req, 'auth_token');
    if (!tokens || tokens.length === 0) return res.status(401).json({ success: false, message: 'Access denied. No token provided.' });

    let verifiedUser = null;
    let sessionError = null;

    for (const token of tokens) {
        try {
            const user = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
            if (user.role === 'admin') {
                if (user.tokenVersion && user.tokenVersion !== adminTokenVersion) {
                    sessionError = 'Admin session invalidated or logged in elsewhere.';
                    continue;
                }
                verifiedUser = user;
                break;
            } else if (user.riderId) {
                const dbRider = dbHelpers.getRiderById(user.riderId);
                if (!dbRider) continue;
                if (dbRider.tokenVersion && dbRider.tokenVersion !== user.tokenVersion) {
                    sessionError = 'Session expired. You have logged in from another device.';
                    continue;
                }
                verifiedUser = user;
                break;
            } else if (user.role === 'agent') {
                verifiedUser = user;
                break;
            }
        } catch (_) {}
    }

    if (!verifiedUser) {
        console.warn('[AUTH] Token verification failed');
        return res.status(sessionError ? 401 : 403).json({ success: false, message: sessionError || 'Invalid or expired token.' });
    }

    req.user = verifiedUser;
    next();
}

function authenticateAdminToken(req, res, next) {
    const tokens = getAuthTokens(req, 'admin_token');
    if (!tokens || tokens.length === 0) return res.status(401).json({ success: false, message: 'Admin access denied. No token provided.' });

    let verifiedUser = null;
    let authError = null;

    for (const token of tokens) {
        try {
            const user = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
            if (user && user.role === 'admin') {
                if (user.tokenVersion && user.tokenVersion !== adminTokenVersion) {
                    authError = 'Admin session invalidated or logged in elsewhere.';
                    continue;
                }
                verifiedUser = user;
                break;
            }
        } catch (_) {}
    }

    if (!verifiedUser) {
        console.warn('[AUTH] Admin role authorization rejected');
        return res.status(authError ? 401 : 403).json({ success: false, message: authError || 'Invalid or expired admin token.' });
    }

    req.user = verifiedUser;
    next();
}

function authenticateAgentToken(req, res, next) {
    const token = extractToken(req, 'auth_token');
    if (!token) return res.status(401).json({ success: false, message: 'Agent access denied. No token provided.' });

    jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] }, (err, user) => {
        if (err || user.role !== 'agent') return res.status(403).json({ success: false, message: 'Invalid or expired agent token.' });
        
        const dbAgent = dbHelpers.getAgentById(user.agentId);
        if (!dbAgent) return res.status(401).json({ success: false, message: 'Agent not found.' });
        if (dbAgent.tokenVersion && dbAgent.tokenVersion !== user.tokenVersion) {
            return res.status(401).json({ success: false, message: 'Session expired. You have logged in from another device.' });
        }

        req.user = user;
        next();
    });
}

// Global Logout Endpoint (Clears HttpOnly tokens and revokes active token version)
app.post('/api/auth/logout', (req, res) => {
    const adminToken = extractToken(req, 'admin_token');
    if (adminToken) {
        try {
            const user = jwt.verify(adminToken, JWT_SECRET, { algorithms: ['HS256'] });
            if (user && user.role === 'admin') {
                adminTokenVersion++;
            }
        } catch (_) {}
    }
    clearAuthCookies(res);
    res.json({ success: true, message: 'Logged out successfully' });
});

// Paystack Initialize & Verification Helpers (Standard Redirect Checkout)
async function initializePaystackPayment({ email, amountKobo, reference, callbackUrl, metadata = {} }) {
    const secret = process.env.PAYSTACK_SECRET_KEY;
    if (!secret) {
        throw new Error('PAYSTACK_SECRET_KEY is not configured on the server.');
    }
    const response = await axios.post(
        'https://api.paystack.co/transaction/initialize',
        {
            email,
            amount: amountKobo,
            currency: 'NGN',
            reference,
            callback_url: callbackUrl,
            metadata
        },
        {
            headers: {
                'Authorization': `Bearer ${secret}`,
                'Content-Type': 'application/json'
            },
            timeout: 10000
        }
    );
    if (!response.data || !response.data.status || !response.data.data || !response.data.data.authorization_url) {
        throw new Error((response.data && response.data.message) || 'Failed to initialize Paystack checkout.');
    }
    return response.data.data.authorization_url;
}

async function verifyPaystackPayment(reference) {
    try {
        const response = await axios.get(`https://api.paystack.co/transaction/verify/${encodeURIComponent(reference)}`, {
            headers: { 'Authorization': `Bearer ${process.env.PAYSTACK_SECRET_KEY}` },
            timeout: 10000
        });
        return response.data.status === true && response.data.data.status === 'success';
    } catch (err) {
        console.error('Paystack Verify Error:', err.response ? err.response.data : err.message);
        return false;
    }
}

// Development request logger (suppressed in production)
if (!IS_PRODUCTION) {
    app.use((req, res, next) => {
        console.log(`[${new Date().toISOString()}] ${req.method} ${req.url}`);
        next();
    });
}

const PUBLIC_DIR = IS_PRODUCTION && fs.existsSync(path.join(__dirname, '../dist/public')) ? path.join(__dirname, '../dist/public') : path.join(__dirname, '../public');

// ── Server-Side Protected Admin Route (Role-Level Security) ─────────────────
// Ensures admin dashboard HTML and scripts can NEVER be downloaded by unauthenticated users
app.get(['/admin', '/admin.html'], (req, res) => {
    const token = extractToken(req, 'admin_token');
    if (!token) {
        return res.redirect('/admin-login.html?auth=required');
    }
    jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] }, (err, user) => {
        if (err || user.role !== 'admin' || (user.tokenVersion && user.tokenVersion !== adminTokenVersion)) {
            clearAuthCookies(res);
            return res.redirect('/admin-login.html?auth=invalid');
        }
        res.sendFile(path.join(PUBLIC_DIR, 'admin.html'));
    });
});

// ── Admin Login Route (Public Portal for Administrators) ────────────────────
app.get(['/admin-login', '/admin-login.html'], (req, res) => {
    const token = extractToken(req, 'admin_token');
    if (token) {
        try {
            const user = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
            if (user && user.role === 'admin' && (!user.tokenVersion || user.tokenVersion === adminTokenVersion)) {
                return res.redirect('/admin');
            }
        } catch (_) {}
    }
    res.sendFile(path.join(PUBLIC_DIR, 'admin-login.html'));
});

// Route legacy ?role=admin queries directly to dedicated admin portal
app.get('/login.html', (req, res, next) => {
    if (req.query.role === 'admin') {
        const query = req.query.auth ? `?auth=${encodeURIComponent(req.query.auth)}` : '';
        return res.redirect(`/admin-login.html${query}`);
    }
    next();
});

// ── Server-Side Protected Agent Dashboard Route ─────────────────────────────
app.get(['/agent-dashboard', '/agent-dashboard.html'], (req, res) => {
    const token = extractToken(req, 'auth_token');
    if (!token) {
        return res.redirect('/agent-login.html?auth=required');
    }
    jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] }, (err, user) => {
        if (err || user.role !== 'agent') {
            clearAuthCookies(res);
            return res.redirect('/agent-login.html?auth=invalid');
        }
        res.sendFile(path.join(PUBLIC_DIR, 'agent-dashboard.html'));
    });
});

// Intercept direct static access to sensitive templates and source maps
app.use((req, res, next) => {
    if (req.path === '/admin.html' || req.path === '/agent-dashboard.html') {
        return res.status(403).send('Forbidden: Direct access prohibited.');
    }
    if (req.path.endsWith('.map')) {
        return res.status(404).send('Not Found');
    }
    next();
});

app.use(express.static(PUBLIC_DIR, { 
    extensions: ['html'], 
    dotfiles: 'deny',
    setHeaders: (res, filePath) => {
        // Block source map probing
        if (filePath.endsWith('.map')) {
            res.status(404).end();
            return;
        }
        // Prevent client-side disk caching of HTML application templates
        if (filePath.endsWith('.html')) {
            res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate, private');
            res.setHeader('Pragma', 'no-cache');
            res.setHeader('Expires', '0');
        }
    }
}));

// Hardened uploads serving: Prevent script execution and XSS
const secureUploadHeaders = (req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; sandbox");
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    next();
};
app.use('/uploads', secureUploadHeaders, express.static(UPLOADS_DIR, { dotfiles: 'deny' }));
app.use('/uploads', secureUploadHeaders, express.static(path.join(__dirname, '../public/uploads'), { dotfiles: 'deny' }));

// ── Hardened Storage Configuration (Whitelisted Extensions & UUID Filenames) ─
const ALLOWED_MIME_EXT_MAP = {
    'image/jpeg': ['.jpg', '.jpeg'],
    'image/png': ['.png'],
    'image/webp': ['.webp'],
    'application/pdf': ['.pdf']
};

const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        cb(null, UPLOADS_DIR);
    },
    filename: function (req, file, cb) {
        const ext = path.extname(file.originalname).toLowerCase();
        const allowedExts = ALLOWED_MIME_EXT_MAP[file.mimetype] || [];
        const finalExt = allowedExts.includes(ext) ? ext : (allowedExts[0] || '.bin');
        const safeName = `${file.fieldname}-${uuidv4()}${finalExt}`;
        cb(null, safeName);
    }
});

const fileFilter = (req, file, cb) => {
    const rawName = String(file.originalname || '');
    // Reject path traversals, null bytes, and double extensions
    if (rawName.includes('\0') || rawName.includes('/') || rawName.includes('\\')) {
        return cb(new Error('Invalid filename structure.'), false);
    }
    const ext = path.extname(rawName).toLowerCase();
    const allowedExts = ALLOWED_MIME_EXT_MAP[file.mimetype];
    if (!allowedExts || !allowedExts.includes(ext)) {
        return cb(new Error('Invalid file type or extension mismatch. Only JPEG, PNG, WEBP, and PDF files are allowed.'), false);
    }
    cb(null, true);
};

const upload = multer({ 
    storage: storage,
    limits: { fileSize: 5 * 1024 * 1024, files: 10 }, // 5MB limit per file
    fileFilter: fileFilter
});

/**
 * Inspects the first 12 bytes of an uploaded file to verify its true binary signature.
 * Prevents extension/MIME spoofing (e.g. HTML, scripts, or executables renamed to .jpg).
 */
function detectFileSignature(filePath) {
    const fd = fs.openSync(filePath, 'r');
    try {
        const buf = Buffer.alloc(12);
        const bytesRead = fs.readSync(fd, buf, 0, 12, 0);
        if (bytesRead >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
            return 'image/jpeg';
        }
        if (
            bytesRead >= 8 &&
            buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 &&
            buf[4] === 0x0d && buf[5] === 0x0a && buf[6] === 0x1a && buf[7] === 0x0a
        ) {
            return 'image/png';
        }
        if (
            bytesRead >= 12 &&
            buf.toString('ascii', 0, 4) === 'RIFF' &&
            buf.toString('ascii', 8, 12) === 'WEBP'
        ) {
            return 'image/webp';
        }
        if (bytesRead >= 5 && buf.toString('ascii', 0, 5) === '%PDF-') {
            return 'application/pdf';
        }
        return null;
    } finally {
        fs.closeSync(fd);
    }
}

function cleanupUploadedFiles(filesMap) {
    if (!filesMap || typeof filesMap !== 'object') return;
    for (const fileArr of Object.values(filesMap)) {
        if (!Array.isArray(fileArr)) continue;
        for (const f of fileArr) {
            if (f && f.path) {
                try { fs.unlinkSync(f.path); } catch (_) {}
            }
        }
    }
}

function verifyUploadedMagicBytes(req, res, next) {
    if (!req.files || typeof req.files !== 'object') return next();

    for (const [fieldName, fileArr] of Object.entries(req.files)) {
        if (!Array.isArray(fileArr)) continue;
        for (const file of fileArr) {
            let detectedMime = null;
            try {
                detectedMime = detectFileSignature(file.path);
            } catch (_) {
                detectedMime = null;
            }

            const isImageField = fieldName === 'passportPhoto';
            const isValidImage = detectedMime === 'image/jpeg' || detectedMime === 'image/png' || detectedMime === 'image/webp';

            if (!detectedMime || detectedMime !== file.mimetype || (isImageField && !isValidImage)) {
                cleanupUploadedFiles(req.files);
                return res.status(400).json({
                    success: false,
                    message: isImageField
                        ? 'Invalid photo file. Please upload a real JPEG, PNG, or WEBP image.'
                        : 'Invalid or corrupted file detected. File contents do not match a valid image or PDF.'
                });
            }
        }
    }
    next();
}

// Helper to save rider to Google Sheets (NON-BLOCKING)
async function saveToGoogleSheets(rider) {
    const scriptUrl = process.env.GOOGLE_SCRIPT_URL;
    if (!scriptUrl) return;

    try {
        const baseUrl = process.env.BASE_URL || `http://127.0.0.1:${PORT}`;
        const payload = {
            riderId: rider.riderId,
            name: rider.name,
            phone: rider.phone,
            altPhone: rider.altPhone || '',
            address: rider.address || '',
            dob: rider.dob || '',
            plateNumber: rider.plateNumber,
            status: rider.status,
            reference: rider.reference,
            expiryDate: rider.expiryDate || '',
            vehicleType: rider.vehicleType || 'motorcycle',
            // Bike / Vehicle Info
            bikeBrand: rider.vehicle?.brand || rider.bike?.brand || '',
            bikeModel: rider.vehicle?.model || rider.bike?.model || '',
            bikeColor: rider.vehicle?.color || rider.bike?.color || '',
            ownershipType: rider.vehicle?.ownershipType || rider.bike?.ownershipType || '',
            // Documents
            passportUrl: rider.documents?.passportPhoto ? `${baseUrl}${rider.documents.passportPhoto.url}` : '',
            licenseUrl: rider.documents?.licenseDoc ? `${baseUrl}${rider.documents.licenseDoc.url}` : '',
            licenseNumber: rider.documents?.licenseDoc?.number || '',
            bikePapersUrl: rider.documents?.bikePapers ? `${baseUrl}${rider.documents.bikePapers.url}` : '',
            insuranceUrl: rider.documents?.insuranceDoc ? `${baseUrl}${rider.documents.insuranceDoc.url}` : '',
            insuranceNumber: rider.documents?.insuranceDoc?.number || '',
            // Emergency
            emergencyName: rider.emergencyContact?.name || '',
            emergencyPhone: rider.emergencyContact?.phone || '',
            emergencyRel: rider.emergencyContact?.relationship || '',
            emergencyBloodGroup: rider.emergencyContact?.bloodGroup || '',
            emergencyGenotype: rider.emergencyContact?.genotype || '',
            // User Medical
            riderBloodGroup: rider.medical?.bloodGroup || '',
            riderGenotype: rider.medical?.genotype || '',
            riderAllergies: rider.medical?.allergies || '',
            riderHospital: rider.medical?.hospitalPreference || ''
        };

        await axios.post(scriptUrl, payload, { timeout: 10000 });
        if (!IS_PRODUCTION) console.log('[SHEETS] Rider successfully synced to Google Sheets');
    } catch (err) {
        console.error('Google Sheets Sync Failed:', err.message);
    }
}

// --- MULTI-GATEWAY SMS NOTIFICATION SERVICE (TERMII / TWILIO / LOCAL) ---
function formatNigerianPhone(phone) {
    if (!phone) return null;
    let clean = String(phone).trim().replace(/[\s\-\(\)]/g, '');
    if (clean.startsWith('+')) clean = clean.slice(1);
    if (clean.startsWith('0') && clean.length === 11) {
        clean = '234' + clean.slice(1);
    } else if (!clean.startsWith('234') && clean.length === 10) {
        clean = '234' + clean;
    }
    return clean;
}

async function sendSMS(phone, message) {
    const rawPhone = String(phone || '').trim();
    if (!rawPhone || !message) return false;
    
    const formattedPhone = formatNigerianPhone(rawPhone);
    const maskedPhone = formattedPhone ? formattedPhone.replace(/(\d{4})\d+(\d{3})/, '$1****$2') : rawPhone;

    // 1. Termii Integration (Preferred SMS Gateway for Nigeria with DND bypass)
    const termiiKey = process.env.TERMII_API_KEY;
    if (termiiKey) {
        try {
            const senderId = process.env.TERMII_SENDER_ID || 'MyVault';
            const termiiRes = await axios.post('https://api.ng.termii.com/api/sms/send', {
                to: formattedPhone,
                from: senderId,
                sms: message,
                type: 'plain',
                channel: 'dnd', // Priority emergency delivery: bypasses telecom DND filters in Nigeria
                api_key: termiiKey
            }, { timeout: 7000 });
            
            if (termiiRes.data && (termiiRes.data.code === 'ok' || termiiRes.data.message === 'Successfully Sent')) {
                console.log(`[SMS-TERMII] Emergency notification delivered to: ${maskedPhone}`);
                return true;
            }
        } catch (tErr) {
            console.error('[SMS-TERMII] Delivery error:', tErr.response ? tErr.response.data : tErr.message);
        }
    }

    // 2. Twilio Integration (International Fallback)
    const twilioSid = process.env.TWILIO_ACCOUNT_SID;
    const twilioAuth = process.env.TWILIO_AUTH_TOKEN;
    const twilioFrom = process.env.TWILIO_PHONE_NUMBER;
    if (twilioSid && twilioAuth && twilioFrom) {
        try {
            const toE164 = formattedPhone ? `+${formattedPhone}` : rawPhone;
            const twilioUrl = `https://api.twilio.com/2010-04-01/Accounts/${twilioSid}/Messages.json`;
            const params = new URLSearchParams();
            params.append('To', toE164);
            params.append('From', twilioFrom);
            params.append('Body', message);

            const twilioRes = await axios.post(twilioUrl, params.toString(), {
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded',
                    'Authorization': 'Basic ' + Buffer.from(`${twilioSid}:${twilioAuth}`).toString('base64')
                },
                timeout: 7000
            });
            if (twilioRes.status === 200 || twilioRes.status === 201) {
                console.log(`[SMS-TWILIO] Emergency notification delivered to: ${maskedPhone}`);
                return true;
            }
        } catch (twErr) {
            console.error('[SMS-TWILIO] Delivery error:', twErr.response ? twErr.response.data : twErr.message);
        }
    }

    // 3. Fallback Dispatch Logger
    if (!IS_PRODUCTION) {
        console.log(`[SMS-DEV-SIMULATOR] Emergency notification dispatched to: ${maskedPhone} (${message.length} chars)\nContent: "${message}"`);
    } else {
        console.log(`[SMS] Notification dispatched to: ${maskedPhone}`);
    }
    return true;
}

// --- DOCUMENT EXPIRY CRON JOB ---
// Runs every 24 hours to check for documents expiring in exactly 14 days
const TWENTY_FOUR_HOURS = 24 * 60 * 60 * 1000;
setInterval(() => {
    try {
        const riders = dbHelpers.getAllRiders();
        const today = new Date();
        const warningTarget = new Date(today);
        warningTarget.setDate(today.getDate() + 14);
        const targetDateStr = warningTarget.toISOString().split('T')[0];

        riders.forEach(rider => {
            if (rider.status !== 'Active' || !rider.documents) return;
            
            const docsToCheck = [
                { name: 'Driver License', doc: rider.documents.licenseDoc },
                { name: 'Vehicle Insurance', doc: rider.documents.insuranceDoc }
            ];

            docsToCheck.forEach(item => {
                if (item.doc && item.doc.expiryDate === targetDateStr) {
                    sendSMS(rider.phone, `Hello ${rider.name}, your ${item.name} expires in 14 days (${targetDateStr}). Please upload a new copy to your MyVault to remain compliant.`);
                }
            });
        });
    } catch (err) {
        console.error('[CRON] Error running expiry check:', err.message);
    }
}, TWENTY_FOUR_HOURS);

// ---------------------------------------------------------
// ADMIN ROUTES
// ---------------------------------------------------------

// Admin Login (Secure Constant-Time & Bcrypt Verification)
app.post('/api/admin/login', adminAuthLimiter, async (req, res) => {
    const { username, password } = req.body || {};
    const inputUser = String(username || '').trim();
    const inputPass = String(password || '').trim();

    if (!inputUser || !inputPass) {
        return res.status(400).json({ success: false, message: 'Username and password are required.' });
    }

    const configuredUser = (process.env.ADMIN_USERNAME || 'admin').trim();
    const configuredPass = process.env.ADMIN_PASSWORD ? process.env.ADMIN_PASSWORD.trim() : null;
    const configuredPassHash = process.env.ADMIN_PASSWORD_HASH || null;

    // Reject insecure defaults in any environment
    if (configuredPass === 'adminpass123') {
        console.error('[SECURITY FATAL] Insecure default admin password detected. Access denied.');
        return res.status(500).json({ success: false, message: 'Admin authentication requires a secure ADMIN_PASSWORD in .env. The default is not allowed.' });
    }

    // Require at least one password source to be configured
    if (!configuredPass && !configuredPassHash) {
        console.error('[SECURITY FATAL] No ADMIN_PASSWORD or ADMIN_PASSWORD_HASH configured. Admin login disabled.');
        return res.status(500).json({ success: false, message: 'Admin authentication is not configured. Set ADMIN_PASSWORD or ADMIN_PASSWORD_HASH in environment variables.' });
    }

    // Constant-time username matching
    const maxLen = Math.max(inputUser.length, configuredUser.length, 32);
    const userBuf1 = Buffer.from(inputUser.toLowerCase().padEnd(maxLen, ' '));
    const userBuf2 = Buffer.from(configuredUser.toLowerCase().padEnd(maxLen, ' '));
    const isUserMatch = crypto.timingSafeEqual(userBuf1, userBuf2);

    let isPassMatch = false;
    if (configuredPassHash) {
        isPassMatch = await bcrypt.compare(inputPass, configuredPassHash);
    } else if (configuredPass) {
        // Compare with constant-time comparison
        const passMaxLen = Math.max(inputPass.length, configuredPass.length, 32);
        const passBuf1 = Buffer.from(inputPass.padEnd(passMaxLen, ' '));
        const passBuf2 = Buffer.from(configuredPass.padEnd(passMaxLen, ' '));
        isPassMatch = crypto.timingSafeEqual(passBuf1, passBuf2);
    }

    if (isUserMatch && isPassMatch) {
        adminTokenVersion++;
        const token = jwt.sign({ role: 'admin', tokenVersion: adminTokenVersion }, JWT_SECRET, { expiresIn: '12h' });
        // Set secure HttpOnly cookie
        setAuthCookie(res, 'admin_token', token, 12 * 60 * 60 * 1000);
        console.log(`[AUTH] Admin successfully authenticated (user: ${inputUser})`);
        return res.json({ success: true, token });
    } else {
        console.warn(`[AUTH] Failed admin login attempt for username: "${inputUser}"`);
        return res.status(401).json({ success: false, message: 'Invalid admin username or password.' });
    }
});

// Get Admin Notifications
app.get('/api/admin/notifications', authenticateAdminToken, (req, res) => {
    try {
        const pendingCount = dbHelpers.getPendingRequestsCount();
        res.json({ success: true, pendingCount });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Failed to fetch notifications' });
    }
});

// Get All Users (Admin)
app.get('/api/admin/riders', authenticateAdminToken, (req, res) => {
    try {
        const riders = dbHelpers.getAllRiders();
        // Remove pin from payloads before sending
        const safeRiders = riders.map(({ pin, ...safeData }) => safeData);
        res.json({ success: true, riders: safeRiders });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Failed to fetch riders' });
    }
});

// Get Analytics (Admin)
app.get('/api/admin/analytics', authenticateAdminToken, (req, res) => {
    try {
        const data = dbHelpers.getAnalyticsData();
        res.json({ success: true, data });
    } catch (error) {
        console.error("Analytics Error: ", error);
        res.status(500).json({ success: false, message: 'Failed to fetch analytics' });
    }
});

// Add Agent (Admin)
app.post('/api/admin/add-agent', authenticateAdminToken, async (req, res) => {
    const { name, phone, pin } = req.body;
    if (!name || !phone || !pin) return res.status(400).json({ success: false, message: 'Name, phone, and PIN required' });
    if (dbHelpers.getAgentByPhone(phone)) return res.status(400).json({ success: false, message: 'Phone already registered to an agent' });

    try {
        const salt = await bcrypt.genSalt(10);
        const hashedPin = await bcrypt.hash(pin, salt);
        const agentId = `AGT-${crypto.randomInt(10000, 99999)}`;

        const newAgent = {
            agentId,
            name,
            phone,
            pin: hashedPin,
            createdAt: new Date().toISOString()
        };

        dbHelpers.insertAgent(newAgent);
        res.json({ success: true, message: `Agent ${name} added successfully`, agentId });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Failed to add agent' });
    }
});

// Get All Agents (Admin)
app.get('/api/admin/agents', authenticateAdminToken, (req, res) => {
    try {
        const agents = dbHelpers.getAllAgents();
        const safeAgents = agents.map(({ pin, ...safeData }) => safeData);
        
        // Count onboarded users for each agent
        const riders = dbHelpers.getAllRiders();
        safeAgents.forEach(agent => {
            agent.onboardedCount = riders.filter(r => r.onboardedBy === agent.agentId).length;
        });

        res.json({ success: true, agents: safeAgents });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Failed to fetch agents' });
    }
});

// Update User Status (Admin)
app.post('/api/admin/rider/status', authenticateAdminToken, (req, res) => {
    const { riderId, status } = req.body;
    if (!riderId || !status) return res.status(400).json({ success: false, message: 'User ID and Status required' });

    try {
        const rider = dbHelpers.getRiderById(riderId);
        if (!rider) return res.status(404).json({ success: false, message: 'Rider not found' });

        rider.status = status;

        // If activating and no expiry date is set, grant 12 months from now
        if (status === 'Active' && !rider.expiryDate) {
            const expiry = new Date();
            expiry.setMonth(expiry.getMonth() + 12);
            rider.expiryDate = expiry.toISOString().split('T')[0];
        }

        dbHelpers.updateRider(rider.riderId, rider);
        saveToGoogleSheets(rider);
        res.json({ success: true, message: `Rider ${riderId} status updated to ${status}`, expiryDate: rider.expiryDate });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Failed to update status' });
    }
});

// Admin Direct Edit Rider (Name, Phone, Plate, Status)
app.post('/api/admin/rider/update', authenticateAdminToken, (req, res) => {
    const { riderId, name, fullName, phone, plateNumber, status } = req.body;
    if (!riderId) return res.status(400).json({ success: false, message: 'User ID is required' });

    try {
        const rider = dbHelpers.getRiderById(riderId);
        if (!rider) return res.status(404).json({ success: false, message: 'Rider not found' });

        const targetName = name !== undefined ? name : fullName;
        if (targetName && typeof targetName === 'string' && targetName.trim()) {
            rider.name = targetName.trim();
        }
        if (phone && typeof phone === 'string' && phone.trim()) {
            rider.phone = phone.trim();
        }
        if (plateNumber !== undefined) {
            rider.plateNumber = String(plateNumber).trim();
            if (rider.vehicle) rider.vehicle.plateNumber = rider.plateNumber;
            if (rider.bike) rider.bike.plateNumber = rider.plateNumber;
        }
        if (status && ['Active', 'Suspended', 'Pending'].includes(status)) {
            rider.status = status;
        }

        dbHelpers.updateRider(rider.riderId, rider);
        saveToGoogleSheets(rider);

        console.log(`[ADMIN] Updated rider details for ${rider.riderId} - Name: "${rider.name}"`);
        res.json({ success: true, message: `Rider ${riderId} details updated successfully`, rider });
    } catch (error) {
        console.error('Admin update rider error:', error);
        res.status(500).json({ success: false, message: 'Failed to update rider details' });
    }
});

// Admin Force Reset User PIN
app.post('/api/admin/rider/reset-pin', authenticateAdminToken, async (req, res) => {
    const { riderId, newPin } = req.body;
    if (!riderId || !newPin) return res.status(400).json({ success: false, message: 'User ID and new PIN required' });
    if (newPin.length !== 4) return res.status(400).json({ success: false, message: 'PIN must be exactly 4 digits' });

    try {
        const rider = dbHelpers.getRiderById(riderId);
        if (!rider) return res.status(404).json({ success: false, message: 'Rider not found' });

        const salt = await bcrypt.genSalt(10);
        rider.pin = await bcrypt.hash(newPin, salt);
        dbHelpers.updateRider(riderId, rider);
        
        res.json({ success: true, message: `PIN for ${riderId} reset successfully` });
    } catch (err) {
        console.error('Admin PIN reset error:', err);
        res.status(500).json({ success: false, message: 'Failed to reset PIN' });
    }
});

// Admin Delete Rider
app.delete('/api/admin/rider/:id', authenticateAdminToken, async (req, res) => {
    const riderId = req.params.id;
    try {
        const rider = dbHelpers.getRiderById(riderId);
        if (!rider) return res.status(404).json({ success: false, message: 'Rider not found' });
        
        // Delete rider and associations from DB
        dbHelpers.deleteRider(riderId);
        
        // Try to delete physical images if they exist
        const fs = require('fs');
        const path = require('path');
        if (rider.passportImage) {
            const passportPath = path.join(UPLOADS_DIR, rider.passportImage.replace('/uploads/', ''));
            if (fs.existsSync(passportPath)) fs.unlinkSync(passportPath);
        }
        if (rider.idCardImage) {
            const idCardPath = path.join(UPLOADS_DIR, rider.idCardImage.replace('/uploads/', ''));
            if (fs.existsSync(idCardPath)) fs.unlinkSync(idCardPath);
        }
        
        res.json({ success: true, message: `Rider ${riderId} deleted successfully` });
    } catch (err) {
        console.error('Admin delete rider error:', err);
        res.status(500).json({ success: false, message: 'Failed to delete rider' });
    }
});

// Admin Delete Agent
app.delete('/api/admin/agent/:id', authenticateAdminToken, async (req, res) => {
    const agentId = req.params.id;
    try {
        const agent = dbHelpers.getAgentById(agentId);
        if (!agent) return res.status(404).json({ success: false, message: 'Agent not found' });
        
        dbHelpers.deleteAgent(agentId);
        res.json({ success: true, message: `Agent ${agentId} deleted successfully` });
    } catch (err) {
        console.error('Admin delete agent error:', err);
        res.status(500).json({ success: false, message: 'Failed to delete agent' });
    }
});

// ---------------------------------------------------------
// VERIFIED HOSPITALS & HEALTHCARE DIRECTORY
// ---------------------------------------------------------

// GET /api/admin/hospitals - List and search hospitals for admin
app.get('/api/admin/hospitals', authenticateAdminToken, (req, res) => {
    try {
        const { search, state, type, status, page, limit } = req.query;
        const result = dbHelpers.getHospitals({
            search,
            state,
            type,
            status,
            page: parseInt(page, 10) || 1,
            limit: parseInt(limit, 10) || 50
        });
        const stats = dbHelpers.getHospitalsStats();
        res.json({
            success: true,
            hospitals: result.hospitals,
            pagination: result.pagination,
            stats
        });
    } catch (err) {
        console.error('Error fetching admin hospitals:', err);
        res.status(500).json({ success: false, message: 'Failed to fetch verified hospitals' });
    }
});

// POST /api/admin/hospitals - Add a verified hospital
app.post('/api/admin/hospitals', authenticateAdminToken, (req, res) => {
    try {
        const { name, state, phone, address, type } = req.body;
        if (!name || !name.trim()) {
            return res.status(400).json({ success: false, message: 'Hospital Name is required' });
        }
        if (!state || !state.trim()) {
            return res.status(400).json({ success: false, message: 'State is required' });
        }
        if (!phone || !phone.trim()) {
            return res.status(400).json({ success: false, message: '24/7 Emergency Phone Number is required' });
        }

        const hospital = dbHelpers.insertHospital(req.body);
        console.log(`[HOSPITAL] Added verified hospital "${hospital.name}" (${hospital.hospitalId}) in ${hospital.state}`);
        res.json({
            success: true,
            hospital,
            message: `Hospital "${hospital.name}" successfully registered in verified directory.`
        });
    } catch (err) {
        console.error('Error creating hospital:', err);
        res.status(500).json({ success: false, message: err.message || 'Failed to register hospital' });
    }
});

// PUT /api/admin/hospitals/:id - Update hospital details or status
app.put('/api/admin/hospitals/:id', authenticateAdminToken, (req, res) => {
    try {
        const id = req.params.id;
        const updated = dbHelpers.updateHospital(id, req.body);
        if (!updated) {
            return res.status(404).json({ success: false, message: 'Hospital not found' });
        }
        res.json({
            success: true,
            hospital: updated,
            message: 'Hospital record updated successfully.'
        });
    } catch (err) {
        console.error('Error updating hospital:', err);
        res.status(500).json({ success: false, message: 'Failed to update hospital record' });
    }
});

// DELETE /api/admin/hospitals/:id - Remove hospital from directory
app.delete('/api/admin/hospitals/:id', authenticateAdminToken, (req, res) => {
    try {
        const id = req.params.id;
        const result = dbHelpers.deleteHospital(id);
        if (!result.deleted) {
            return res.status(404).json({ success: false, message: 'Hospital not found' });
        }
        res.json({ success: true, message: 'Hospital removed from directory.' });
    } catch (err) {
        console.error('Error deleting hospital:', err);
        res.status(500).json({ success: false, message: 'Failed to delete hospital' });
    }
});

// GET /api/hospitals/verified - Public SOS & autocomplete endpoint
app.get('/api/hospitals/verified', (req, res) => {
    try {
        const { search, state, type, lat, lng, radius } = req.query;

        if (lat && lng) {
            const latitude = parseFloat(lat);
            const longitude = parseFloat(lng);
            const radiusKm = parseFloat(radius) || 60;
            const nearby = dbHelpers.getNearbyHospitals(latitude, longitude, radiusKm, 10);
            return res.json({ success: true, hospitals: nearby });
        }

        const result = dbHelpers.getHospitals({
            search,
            state,
            type,
            status: 'verified',
            limit: 25
        });

        res.json({ success: true, hospitals: result.hospitals });
    } catch (err) {
        console.error('Error in public verified hospitals lookup:', err);
        res.status(500).json({ success: false, message: 'Failed to lookup hospitals' });
    }
});

// Admin Free Registration Links Endpoints
app.post('/api/admin/free-links/generate', authenticateAdminToken, (req, res) => {
    try {
        const count = parseInt(req.body.count) || 300;
        const notes = req.body.notes || '';
        const result = dbHelpers.createFreeLinks(count, notes);
        const stats = dbHelpers.getFreeLinksStats();
        res.json({ success: true, message: `Successfully generated ${result.count} free registration links.`, result, stats });
    } catch (error) {
        console.error('Error generating free links:', error);
        res.status(500).json({ success: false, message: 'Failed to generate free registration links' });
    }
});

app.get('/api/admin/free-links', authenticateAdminToken, (req, res) => {
    try {
        const { status, search, page, limit } = req.query;
        const linksData = dbHelpers.getFreeLinks({ status, search, page: parseInt(page) || 1, limit: parseInt(limit) || 50 });
        const stats = dbHelpers.getFreeLinksStats();
        res.json({ success: true, ...linksData, stats });
    } catch (error) {
        console.error('Error fetching free links:', error);
        res.status(500).json({ success: false, message: 'Failed to fetch free links' });
    }
});

app.post('/api/admin/free-links/delete', authenticateAdminToken, (req, res) => {
    try {
        const { ids, clearUnused } = req.body;
        const result = dbHelpers.deleteFreeLinks({ ids, clearUnused });
        const stats = dbHelpers.getFreeLinksStats();
        res.json({ success: true, message: `Deleted ${result.deletedCount} links.`, stats });
    } catch (error) {
        console.error('Error deleting free links:', error);
        res.status(500).json({ success: false, message: 'Failed to delete free links' });
    }
});

// ── CLINICAL EMERGENCY & BREAK-GLASS SURVEILLANCE ENDPOINTS ──────────────────

// GET /api/admin/access-logs - Fetch national emergency & QR access audit logs with filtering
app.get('/api/admin/access-logs', authenticateAdminToken, (req, res) => {
    try {
        const { type, flagStatus, riderId, limit } = req.query;
        const logs = dbHelpers.getAllAccessLogs({ type, flagStatus, riderId, limit });
        res.json({ success: true, logs });
    } catch (error) {
        console.error('Error fetching admin access logs:', error);
        res.status(500).json({ success: false, message: 'Failed to fetch access logs' });
    }
});

// POST /api/admin/access-logs/flag - Update compliance audit flag on an access log
app.post('/api/admin/access-logs/flag', authenticateAdminToken, (req, res) => {
    try {
        const { id, flagStatus, adminNotes } = req.body;
        if (!id) return res.status(400).json({ success: false, message: 'Log ID is required' });
        const ok = dbHelpers.flagAccessLog(id, flagStatus, adminNotes);
        if (ok) {
            res.json({ success: true, message: 'Access log audit flag updated successfully' });
        } else {
            res.status(500).json({ success: false, message: 'Failed to update access log audit flag' });
        }
    } catch (error) {
        console.error('Error flagging access log:', error);
        res.status(500).json({ success: false, message: 'Server error flagging access log' });
    }
});

// GET /api/admin/emergency-sessions/active - Surveillance of currently active emergency sessions
app.get('/api/admin/emergency-sessions/active', authenticateAdminToken, (req, res) => {
    try {
        const seen = new Set();
        const active = [];
        for (const session of emergencySessions.values()) {
            if (session && session.sessionId && !seen.has(session.sessionId)) {
                seen.add(session.sessionId);
                active.push({
                    sessionId: session.sessionId,
                    numericId: session.numericId,
                    riderId: session.riderId,
                    sessionUrl: session.sessionUrl,
                    createdAt: session.createdAt,
                    location: session.location,
                    isClinicallyUnlocked: !!session.isClinicallyUnlocked,
                    clinicalAccessDetails: session.clinicalAccessDetails || null,
                    citizenName: session.rider?.fullName || session.rider?.name || 'Unknown Patient',
                    citizenPhone: session.rider?.phone || '',
                    bloodGroup: session.rider?.emergencyBloodGroup || session.rider?.medical?.bloodGroup || '',
                    genotype: session.rider?.emergencyGenotype || session.rider?.medical?.genotype || ''
                });
            }
        }
        res.json({ success: true, activeSessions: active });
    } catch (error) {
        console.error('Error fetching active emergency sessions:', error);
        res.status(500).json({ success: false, message: 'Failed to fetch active emergency sessions' });
    }
});

// POST /api/admin/emergency-sessions/terminate/:sessionId - Remote kill-switch for emergency sessions
app.post('/api/admin/emergency-sessions/terminate/:sessionId', authenticateAdminToken, (req, res) => {
    try {
        const key = req.params.sessionId;
        let session = emergencySessions.get(key);
        if (!session && !isNaN(key)) session = emergencySessions.get(parseInt(key, 10));

        if (!session) {
            return res.status(404).json({ success: false, message: 'Emergency session not found or already terminated' });
        }

        emergencySessions.delete(session.sessionId);
        emergencySessions.delete(session.numericId);

        // Record statutory administrative override into access_logs
        if (session.riderId) {
            dbHelpers.logAccess(session.riderId, getClientIp(req), req.headers['user-agent'], 'National Command Center', {
                accessType: 'admin_killswitch',
                accessorName: req.body.adminName || 'MyVault National Admin',
                facility: 'National Command Center (Surveillance)',
                role: 'System Administrator',
                reason: req.body.reason || 'Administrative termination of active emergency session'
            });
        }

        res.json({ success: true, message: `Emergency session ${session.sessionId} successfully terminated.` });
    } catch (error) {
        console.error('Error terminating emergency session:', error);
        res.status(500).json({ success: false, message: 'Failed to terminate emergency session' });
    }
});

// Public Free Registration Link Validation Endpoint
app.get('/api/free-token/validate', apiLimiter, (req, res) => {
    try {
        const token = req.query.token;
        const clientIp = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '';
        const validation = dbHelpers.claimOrValidateFreeLink(token, clientIp);
        res.json(validation);
    } catch (error) {
        console.error('Error validating token:', error);
        res.status(500).json({ valid: false, message: 'Server error validating link' });
    }
});

// ---------------------------------------------------------
// AGENT ROUTES
// ---------------------------------------------------------

app.post('/api/agent/login', authLimiter, async (req, res) => {
    const { phone, pin } = req.body || {};
    if (!phone || !pin) return res.status(400).json({ success: false, message: 'Phone and PIN are required.' });
    
    const agent = dbHelpers.getAgentByPhone(phone);
    if (!agent) return res.status(401).json({ success: false, message: 'Invalid phone number or PIN' });

    try {
        const isMatch = await bcrypt.compare(String(pin).trim(), agent.pin);
        if (isMatch) {
            agent.tokenVersion = (agent.tokenVersion || 0) + 1;
            dbHelpers.updateAgent(agent.agentId, agent);
            const token = jwt.sign({ agentId: agent.agentId, role: 'agent', tokenVersion: agent.tokenVersion }, JWT_SECRET, { expiresIn: '12h' });
            setAuthCookie(res, 'auth_token', token, 12 * 60 * 60 * 1000);
            res.json({ success: true, token, agent: { name: agent.name, agentId: agent.agentId } });
        } else {
            res.status(401).json({ success: false, message: 'Invalid phone number or PIN' });
        }
    } catch (err) {
        res.status(500).json({ success: false, message: IS_PRODUCTION ? 'Login error' : err.message });
    }
});

app.get('/api/agent/dashboard', authenticateAgentToken, (req, res) => {
    try {
        const agentId = req.user.agentId;
        const allRiders = dbHelpers.getAllRiders();
        
        // Find users onboarded by this agent
        const onboardedUsers = allRiders.filter(r => r.onboardedBy === agentId);
        
        // Calculate commission (₦1,000 per user: ₦5,000 retail - ₦4,000 wholesale agent rate)
        const commissionPerUser = 1000;
        const totalCommission = onboardedUsers.length * commissionPerUser;

        // Strip sensitive info from the list sent to agent (only names, status, reference)
        const recentUsers = onboardedUsers.map(u => ({
            riderId: u.riderId,
            name: u.name,
            phone: u.phone,
            status: u.status,
            reference: u.reference,
            date: u.registrationDate
        })).reverse();

        res.json({ 
            success: true, 
            stats: { 
                totalOnboarded: onboardedUsers.length,
                estimatedCommission: totalCommission
            },
            recentUsers
        });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Failed to load dashboard data' });
    }
});

app.post('/api/agent/register-rider', authenticateAgentToken, [
    body('name').trim().notEmpty().withMessage('Name is required').escape(),
    body('phone').trim().isNumeric().withMessage('Phone must be numeric').isLength({ min: 10, max: 15 }).withMessage('Invalid phone length'),
    body('pin').optional().isLength({ min: 4, max: 4 }).isNumeric().withMessage('PIN must be exactly 4 digits'),
    body('plateNumber').optional({ checkFalsy: true }).trim().escape()
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ success: false, message: errors.array()[0].msg });

    try {

        const { name, phone, altPhone, address, dob, plateNumber, userType, vehicleType, bloodType, allergies, emergencyContactName, emergencyContactPhone, emergencyContactsStr } = req.body;
        let emergencyContacts = [];
        try { if (emergencyContactsStr) emergencyContacts = JSON.parse(emergencyContactsStr); } catch(e) {}
        if (emergencyContacts.length === 0 && emergencyContactName) {
            emergencyContacts.push({ name: emergencyContactName, phone: emergencyContactPhone });
        }
        if (dbHelpers.getRiderByPhone(phone)) return res.status(400).json({ success: false, message: 'Phone number already registered' });

        // Generate random PIN if agent didn't provide one
        const plainPin = req.body.pin || crypto.randomInt(1000, 9999).toString();
        const salt = await bcrypt.genSalt(10);
        const hashedPin = await bcrypt.hash(plainPin, salt);

        const riderId = `SID-${crypto.randomInt(100000, 999999)}`;
        const reference = `PAY-${Date.now()}-${crypto.randomInt(100, 999)}`;
        const baseUrl = process.env.BASE_URL || `${req.protocol}://${req.get('host')}`;
        const callbackUrl = `${baseUrl}/agent-dashboard.html?payment=success&riderId=${encodeURIComponent(riderId)}&name=${encodeURIComponent(name)}&ref=${encodeURIComponent(reference)}`;

        let authorizationUrl = null;
        try {
            authorizationUrl = await initializePaystackPayment({
                email: `${String(phone).replace(/\s+/g, '')}@riderid.com`,
                amountKobo: 4000 * 100,
                reference,
                callbackUrl,
                metadata: { riderId, riderName: name, riderPhone: phone, agentId: req.user.agentId }
            });
        } catch (payErr) {
            console.error('Paystack Agent Init Error:', payErr.response ? payErr.response.data : payErr.message);
            return res.status(502).json({ success: false, message: 'Could not connect to Paystack checkout. Please try again.' });
        }
        
        const newRider = {
            riderId, name, phone, altPhone, address, dob, plateNumber: plateNumber || '',
            pin: hashedPin,
            userType: userType || 'driver',
            registrationDate: new Date().toISOString().split('T')[0],
            vehicleType: vehicleType || (userType === 'non-driver' ? null : 'motorcycle'),
            bike: { plateNumber: plateNumber || '' },
            vehicle: { type: vehicleType || (userType === 'non-driver' ? null : 'motorcycle'), plateNumber: plateNumber || '' },
            documents: {}, 
            medical: { bloodGroup: bloodType || '', allergies: allergies || 'None' },
            emergencyContacts: emergencyContacts,
            emergencyContact: emergencyContacts[0] || { name: emergencyContactName || '', phone: emergencyContactPhone || '' },
            safety: { sosEnabled: false, theftStatus: 'Safe' },
            status: 'Pending', 
            reference,
            onboardedBy: req.user.agentId // Link to Agent
        };
        
        dbHelpers.insertRider(newRider);

        // Notify user of their account and PIN if it was auto-generated
        if (!req.body.pin) {
            sendSMS(phone, `Welcome ${name}! Your MyVault profile was created by an agent. Your default PIN is ${plainPin}. Please login to change it.`);
        }

        res.json({ 
            success: true, 
            riderId, 
            reference, 
            authorizationUrl,
            paystackPublicKey: process.env.PAYSTACK_PUBLIC_KEY,
            message: 'User registered successfully!' 
        });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Registration failed' });
    }
});

app.post('/api/agent/upload-docs/:riderId', authenticateAgentToken, upload.fields([
    { name: 'passportPhoto', maxCount: 1 },
    { name: 'licenseDoc', maxCount: 1 },
    { name: 'bikePapers', maxCount: 1 },
    { name: 'insuranceDoc', maxCount: 1 },
    { name: 'ninDoc', maxCount: 1 },
    { name: 'healthInsuranceDoc', maxCount: 1 }
]), verifyUploadedMagicBytes, async (req, res) => {
    try {
        const riderId = req.params.riderId;
        const rider = dbHelpers.getRiderById(riderId);
        
        if (!rider) return res.status(404).json({ success: false, message: 'Rider not found' });
        if (rider.onboardedBy !== req.user.agentId) return res.status(403).json({ success: false, message: 'Unauthorized. You did not onboard this user.' });
        if (rider.status === 'Active') return res.status(400).json({ success: false, message: 'User is already active. Cannot modify documents anymore.' });

        // Verify Paystack Payment before accepting docs
        const isPaid = await verifyPaystackPayment(rider.reference);
        if (!isPaid) {
            return res.status(402).json({ success: false, message: 'Payment verification failed. You must pay the fee before uploading documents.' });
        }

        rider.documents = rider.documents || {};
        
        if (req.files && req.files.passportPhoto) rider.documents.passportPhoto = { url: `/uploads/${req.files.passportPhoto[0].filename}` };
        
        const docFields = ['licenseDoc', 'insuranceDoc', 'bikePapers', 'ninDoc'];
        docFields.forEach(field => {
            if (req.files && req.files[field]) {
                rider.documents[field] = {
                    url: `/uploads/${req.files[field][0].filename}`,
                    uploadDate: new Date().toISOString().split('T')[0]
                };
            }
        });
        
        // Auto-Activate since payment is verified and docs are uploaded
        rider.status = 'Active';
        rider.expiryDate = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString().split('T')[0];

        dbHelpers.updateRider(riderId, rider);
        res.json({ success: true, message: 'Documents uploaded successfully and User is now Active!' });
    } catch (err) {
        res.status(500).json({ success: false, message: 'Document upload failed' });
    }
});

// ---------------------------------------------------------
// PUBLIC / RIDER ROUTES
// ---------------------------------------------------------

// ── CREATE Emergency Session ─────────────────────────────────────────────────
// POST /api/emergency/create/:riderId
// Body: { location: { name, latitude, longitude } }
// Returns: { success, sessionId, sessionUrl }
app.post('/api/emergency/create/:riderId', authLimiter, async (req, res) => {
    try {
        const riderId = req.params.riderId;
        const rider = dbHelpers.getRiderById(riderId);
        if (!rider) return res.status(404).json({ success: false, message: 'Rider not found' });

        const sessionId = generateSessionId();
        const numericId = sessionId.replace('MV-EMG-', '');
        const baseUrl = process.env.BASE_URL || `${req.protocol}://${req.get('host')}`;
        const sessionUrl = `${baseUrl}/emergency/${numericId}`;

        const clientIp = getClientIp(req);
        const rawLoc = req.body && req.body.location && typeof req.body.location === 'object' ? req.body.location : null;
        let location = null;

        if (rawLoc && rawLoc.latitude !== undefined && rawLoc.longitude !== undefined) {
            const lat = parseFloat(rawLoc.latitude);
            const lng = parseFloat(rawLoc.longitude);
            if (!isNaN(lat) && !isNaN(lng) && lat >= -90 && lat <= 90 && lng >= -180 && lng <= 180) {
                const safeName = typeof rawLoc.name === 'string'
                    ? rawLoc.name.replace(/[^\w\s,.-]/gi, '').slice(0, 80).trim()
                    : '';
                const resolvedName = await reverseGeocodeCoords(lat, lng);
                location = {
                    latitude: lat,
                    longitude: lng,
                    name: resolvedName || safeName || `${lat.toFixed(5)}, ${lng.toFixed(5)}`,
                    type: 'device_gps'
                };
            }
        }

        if (!location) {
            const safeName = rawLoc && typeof rawLoc.name === 'string'
                ? rawLoc.name.replace(/[^\w\s,.-]/gi, '').slice(0, 80).trim()
                : '';
            if (safeName) {
                location = { name: safeName, ip: clientIp, type: 'reported' };
            } else {
                const ipLocation = await traceIpToLocation(clientIp);
                location = { name: ipLocation, ip: clientIp, type: 'ip_traced' };
            }
        }

        // Safe rider snapshot (strip PIN)
        const { pin, ...safeRider } = rider;

        const session = {
            sessionId,
            numericId,
            riderId,
            sessionUrl,
            createdAt: new Date().toISOString(),
            location,
            rider: safeRider
        };

        // Store by both the full ID and the numeric part for flexible lookup
        emergencySessions.set(sessionId, session);
        emergencySessions.set(numericId, session);

        // Fire-and-forget: notify emergency contacts
        const contacts = rider.emergencyContacts || [];
        if (contacts.length === 0 && rider.emergencyContact) contacts.push(rider.emergencyContact);
        
        contacts.forEach(contact => {
            if (contact && contact.phone) {
                const locText = session.location?.name ? ` near ${session.location.name}` : '';
                const msg = `🚨 EMERGENCY: ${rider.name} has triggered a SOS alert${locText}. ` +
                            `View their emergency profile here: ${sessionUrl}`;
                sendSMS(contact.phone, msg).catch(() => {});
            }
        });

        console.log(`[SOS] Emergency session created: ${sessionId} for rider ${riderId}`);
        res.json({ success: true, sessionId, numericId, sessionUrl, location: session.location });
    } catch (err) {
        console.error('Emergency Create Error:', err);
        res.status(500).json({ success: false, message: 'Failed to create emergency session' });
    }
});

// ── GET /api/qr/token/:riderId ──────────────────────────────────────────────
// Generates a short-lived signed dynamic QR token for digital app screens (anti-screenshot)
app.get('/api/qr/token/:riderId', authLimiter, authenticateToken, (req, res) => {
    try {
        const { riderId } = req.params;
        // Ownership check: only the rider themselves or an admin can generate QR tokens
        if (req.user.riderId !== riderId && req.user.role !== 'admin') {
            return res.status(403).json({ success: false, message: 'Unauthorized: You can only access your own QR token.' });
        }
        const rider = dbHelpers.getRiderById(riderId);
        if (!rider) return res.status(404).json({ success: false, message: 'Rider not found' });
        
        const t = Date.now();
        const token = generateQrToken(riderId, t);
        const cvv = generateCardCvv(riderId);
        res.json({
            success: true,
            riderId,
            t,
            token,
            cvv,
            ttl: 45 // seconds validity window
        });
    } catch (err) {
        console.error('QR Token Error:', err);
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// ── GET /scan/:riderId ───────────────────────────────────────────────────────
// Smart QR scan endpoint. Detects live app screen, physical PVC/sticker, or stale screenshot.
app.get('/scan/:riderId', async (req, res) => {
    try {
        const riderId = req.params.riderId;
        const rider = dbHelpers.getRiderById(riderId);
        if (!rider) return res.status(404).send('Rider not found or deactivated.');

        const sessionId = generateSessionId();
        const numericId = sessionId.replace('MV-EMG-', '');
        const baseUrl = process.env.BASE_URL || `${req.protocol}://${req.get('host')}`;
        const sessionUrl = `${baseUrl}/emergency/${numericId}`;

        // ── Analyze Scan Source & Screenshot Detection ──────────────────────
        const { src, t, token } = req.query;
        let scanDetails = {
            scanType: src || 'standard',
            status: 'live',
            isLive: true,
            isPhysical: false,
            message: 'Verified Live Scan',
            cvv: generateCardCvv(riderId),
            scannedAt: new Date().toISOString()
        };

        if (src === 'digital') {
            const timestamp = parseInt(t, 10);
            const now = Date.now();
            const ageSeconds = !isNaN(timestamp) ? Math.round((now - timestamp) / 1000) : 999999;
            const expectedToken = !isNaN(timestamp) ? generateQrToken(riderId, timestamp) : '';
            const isSignatureValid = token && token === expectedToken;

            if (!isSignatureValid) {
                scanDetails = {
                    scanType: 'digital_invalid',
                    status: 'screenshot',
                    isLive: false,
                    isPhysical: false,
                    ageSeconds,
                    message: '⚠️ UNVERIFIED DIGITAL PASS',
                    scannedAt: new Date().toISOString()
                };
            } else if (ageSeconds > 60) {
                // Screenshot / Expired Digital Pass
                const minsAgo = Math.round(ageSeconds / 60);
                scanDetails = {
                    scanType: 'digital_screenshot',
                    status: 'screenshot',
                    isLive: false,
                    isPhysical: false,
                    ageSeconds,
                    message: `⚠️ SCREENSHOT / EXPIRED QR DETECTED (${minsAgo > 1 ? minsAgo + ' minutes old' : ageSeconds + ' seconds old'})`,
                    capturedAt: new Date(timestamp).toLocaleTimeString(),
                    scannedAt: new Date().toISOString()
                };
            } else {
                // Verified Live Digital App Scan
                scanDetails = {
                    scanType: 'digital_live',
                    status: 'live',
                    isLive: true,
                    isPhysical: false,
                    ageSeconds,
                    message: '✅ VERIFIED LIVE DIGITAL PASS (Active App Screen)',
                    scannedAt: new Date().toISOString()
                };
            }
        } else {
            // Direct physical card scan (Standard clean URL: /scan/:riderId with no query params)
            const tagLabel = src === 'sticker' ? 'Helmet/Windshield Sticker' : 'Physical PVC ID Card';
            scanDetails = {
                scanType: src || 'physical_pvc',
                status: 'physical',
                isLive: true,
                isPhysical: true,
                tagLabel,
                cvv: generateCardCvv(riderId),
                message: `🏷️ AUTHENTIC PHYSICAL CREDENTIAL (${tagLabel})`,
                scannedAt: new Date().toISOString()
            };
        }

        // Safe rider snapshot
        const { pin, ...safeRider } = rider;

        const clientIp = getClientIp(req);
        const userAgent = req.get('user-agent') || '';
        const ipLocation = await traceIpToLocation(clientIp);

        const session = {
            sessionId,
            numericId,
            riderId,
            sessionUrl,
            createdAt: new Date().toISOString(),
            location: { name: ipLocation, ip: clientIp, type: 'ip_traced' },
            rider: safeRider,
            scanDetails
        };

        emergencySessions.set(sessionId, session);
        emergencySessions.set(numericId, session);

        // Audit Trail: Log QR scan event with exact traced location
        dbHelpers.logAccess(riderId, clientIp, userAgent, ipLocation, {
            accessType: scanDetails.scanType || 'public_scan',
            reason: scanDetails.message || 'QR Code Scan'
        });

        // ── Automated Emergency Contact Notification on QR Scan ─────────────
        const contacts = Array.isArray(rider.emergencyContacts) ? [...rider.emergencyContacts] : [];
        if (rider.emergencyContact && typeof rider.emergencyContact === 'object') {
            contacts.push(rider.emergencyContact);
        }
        if (rider.emergencyContactPhone) {
            contacts.push({ name: rider.emergencyContactName || 'Emergency Contact', phone: rider.emergencyContactPhone });
        }

        const seenPhones = new Set();
        contacts.forEach(contact => {
            if (contact && contact.phone) {
                const phoneStr = String(contact.phone).trim();
                if (phoneStr && !seenPhones.has(phoneStr)) {
                    seenPhones.add(phoneStr);
                    let alertHeader = '🚨 EMERGENCY ALERT';
                    if (scanDetails.status === 'screenshot') {
                        alertHeader = '⚠️ EXPIRED / SCREENSHOT SCAN ALERT';
                    } else if (scanDetails.isPhysical) {
                        alertHeader = `🚨 PHYSICAL ${scanDetails.tagLabel ? scanDetails.tagLabel.toUpperCase() : 'ID'} SCAN`;
                    }
                    const locNote = ipLocation && !ipLocation.startsWith('Local Network') ? ` near ${ipLocation}` : '';
                    const victimName = rider.fullName || rider.name || 'Your relative';
                    const msg = `${alertHeader}: ${victimName}'s MyVault Emergency ID was just scanned${locNote}. View live medical profile & status: ${sessionUrl}`;
                    
                    // Immediate automated async dispatch
                    sendSMS(phoneStr, msg).catch(err => {
                        console.error(`[SOS-SMS-FAIL] Failed to dispatch alert to ${phoneStr}:`, err.message);
                    });
                }
            }
        });

        console.log(`[SCAN] QR Code scanned for ${riderId} [${scanDetails.scanType} / ${scanDetails.status}]. Redirecting to ${sessionUrl}`);
        res.redirect(`/emergency/${numericId}`);
    } catch (err) {
        console.error('Scan Error:', err);
        res.status(500).send('Server Error');
    }
});

// Mask phone helper (protects personal privacy on public scan)
function maskPhoneNumber(p) {
    if (!p || p.length < 6) return '---';
    const s = String(p).trim();
    return s.slice(0, 4) + ' *** ' + s.slice(-4);
}

// ── GET Emergency Session (🔴 LEVEL 1 EMERGENCY PROFILE - PUBLIC SCAN) ─────────
// Answers: "What do I need to know about this person RIGHT NOW?"
// Data minimization: excludes NIN, full addresses, internal docs, unmasked phone.
app.get('/api/emergency/:sessionId', (req, res) => {
    const key = req.params.sessionId;
    let session = emergencySessions.get(key);
    if (!session && !isNaN(key)) session = emergencySessions.get(parseInt(key, 10));

    if (!session) {
        return res.status(404).json({ success: false, message: 'Emergency session not found or expired' });
    }

    try {
        const { pin, ...fullRider } = dbHelpers.getRiderById(session.riderId) || session.rider;
        const med = fullRider.medical || {};

        const level1Rider = {
            name: fullRider.name || fullRider.fullName || 'Citizen Profile',
            maskedPhone: maskPhoneNumber(fullRider.phone),
            riderId: fullRider.riderId,
            userType: fullRider.userType || 'citizen',
            plateNumber: fullRider.plateNumber || (fullRider.bike && fullRider.bike.plateNumber) || (fullRider.vehicle && fullRider.vehicle.plateNumber) || '',
            emergencyContact: fullRider.emergencyContact || null,
            emergencyContacts: fullRider.emergencyContacts || (fullRider.emergencyContact ? [fullRider.emergencyContact] : []),
            medical: {
                bloodGroup: med.bloodGroup || '---',
                genotype: med.genotype || '---',
                allergies: med.allergies || 'None reported',
                conditions: med.conditions || 'None reported',
                medications: med.medications || 'None reported',
                refusesBloodTransfusion: !!med.refusesBloodTransfusion,
                advanceDirectiveStatement: med.advanceDirectiveStatement || '',
                primaryDoctorName: med.primaryDoctorName || '',
                primaryDoctorPhone: med.primaryDoctorPhone || '',
                hospitalPreference: med.hospitalPreference || '',
                gender: med.gender || '',
                dateOfBirth: med.dateOfBirth || fullRider.dob || ''
            },
            documents: (fullRider.documents && fullRider.documents.passportPhoto) ? { passportPhoto: fullRider.documents.passportPhoto } : {}
        };

        // Ephemeral Cryptographic Interaction Token for Break-Glass Access
        const interactionTime = Date.now();
        const breakglassToken = crypto.createHmac('sha256', JWT_SECRET)
            .update(`breakglass:${session.sessionId}:${session.riderId}:${interactionTime}`)
            .digest('hex');
        session.breakglassToken = breakglassToken;
        session.breakglassTime = interactionTime;

        const level1Session = { 
            sessionId: session.sessionId,
            numericId: session.numericId,
            createdAt: session.createdAt,
            rider: level1Rider,
            isClinicallyUnlocked: !!session.isClinicallyUnlocked,
            clinicalAccessDetails: session.clinicalAccessDetails || null,
            scanDetails: session.scanDetails || { scanType: 'standard', status: 'live', isLive: true, message: 'Standard Scan', cvv: generateCardCvv(session.riderId) },
            breakglassToken,
            interactionTime
        };
        
        res.json({ success: true, session: level1Session, isLevel1: true });
    } catch (e) {
        console.error('Level 1 Error:', e);
        res.status(500).json({ success: false, message: 'Error retrieving emergency profile' });
    }
});

// ── CLINICAL EMERGENCY ACCESS / BREAK-GLASS (🔵 LEVEL 2 AUTHORISED CLINICAL DATA) ─────
// Protocol for ER doctors, triage nurses, and paramedics treating patients unable to communicate.
// Required: Clinician Name, Medical Facility, Role, Emergency Justification.
// Automatically records immutable audit trail and notifies next of kin.
app.post(['/api/emergency/:sessionId/unlock', '/api/emergency/:sessionId/breakglass'], breakglassLimiter, async (req, res) => {
    try {
        const key = req.params.sessionId;
        let session = emergencySessions.get(key);
        if (!session && !isNaN(key)) session = emergencySessions.get(parseInt(key, 10));

        if (!session) {
            return res.status(404).json({ success: false, message: 'Emergency session not found or expired' });
        }

        const { accessorName, facility, role, reason, accessorPhone, breakglassToken, interactionTime, hp_check } = req.body || {};

        // 1. Anti-Bot Honeypot Trap
        if (hp_check) {
            console.warn(`[SECURITY] Bot honeypot triggered on break-glass from IP ${getClientIp(req)}`);
            return res.status(403).json({ success: false, message: 'Access denied: automated verification failed.' });
        }

        // 2. Cryptographic Break-Glass Interaction Token Attestation
        if (!breakglassToken || !interactionTime) {
            console.warn(`[SECURITY] Direct break-glass call without interaction token from IP ${getClientIp(req)}`);
            return res.status(403).json({ 
                success: false, 
                message: 'Security Policy: Direct script execution blocked. Emergency interaction token required.' 
            });
        }

        const elapsedMs = Date.now() - parseInt(interactionTime, 10);
        if (isNaN(elapsedMs) || elapsedMs < 0 || elapsedMs > 15 * 60 * 1000) {
            return res.status(403).json({ 
                success: false, 
                message: 'Emergency interaction token expired. Please refresh the emergency profile.' 
            });
        }

        const expectedToken = crypto.createHmac('sha256', JWT_SECRET)
            .update(`breakglass:${session.sessionId}:${session.riderId}:${interactionTime}`)
            .digest('hex');

        if (breakglassToken !== expectedToken || session.breakglassToken !== breakglassToken) {
            console.warn(`[SECURITY] Invalid break-glass token mismatch from IP ${getClientIp(req)}`);
            return res.status(403).json({ 
                success: false, 
                message: 'Unauthorized emergency access: cryptographic attestation failed.' 
            });
        }

        // Invalidate token immediately to prevent replay attacks
        session.breakglassToken = null;

        if (!accessorName || !facility || !reason) {
            return res.status(400).json({ 
                success: false, 
                message: 'Clinical Access requires Clinician Name, Medical Facility, and Emergency Reason.' 
            });
        }

        const riderId = session.riderId;
        const rider = dbHelpers.getRiderById(riderId) || session.rider;

        const auditMeta = {
            accessType: 'clinical_breakglass',
            accessorName: String(accessorName).trim(),
            facility: String(facility).trim(),
            role: (role || 'Healthcare Professional').trim(),
            reason: String(reason).trim(),
            accessorPhone: accessorPhone ? String(accessorPhone).trim() : null
        };

        const clientIp = getClientIp(req);
        const userAgent = req.get('user-agent') || '';
        let locName = session.location?.name;
        if (!locName || locName === 'Unknown Location') {
            locName = await traceIpToLocation(clientIp);
            if (session.location) session.location.name = locName;
            else session.location = { name: locName, ip: clientIp, type: 'ip_traced' };
        }

        // 1. Immutable Audit Logging with exact location name
        const logResult = dbHelpers.logAccess(riderId, clientIp, userAgent, locName, auditMeta);

        // 2. Automated Alert to Next of Kin
        const contacts = rider.emergencyContacts || [];
        if (contacts.length === 0 && rider.emergencyContact) contacts.push(rider.emergencyContact);

        contacts.forEach(contact => {
            if (contact && contact.phone) {
                const locNote = locName && !locName.startsWith('Local Network') ? ` near ${locName}` : '';
                const alertMsg = `🚨 MyVault Notice: Emergency Clinical Access was requested for ${rider.name} at ${auditMeta.facility}${locNote} by ${auditMeta.accessorName} (${auditMeta.role}). Reason: ${auditMeta.reason}.`;
                sendSMS(contact.phone, alertMsg).catch(() => {});
            }
        });

        // 3. Mark session as clinically unlocked with audit trail details
        const auditInfo = {
            auditId: logResult.id ? `MV-AUDIT-${logResult.id}` : `MV-AUDIT-${Date.now().toString().slice(-6)}`,
            ...auditMeta,
            accessedAt: logResult.timestamp,
            ip: clientIp
        };

        session.isClinicallyUnlocked = true;
        session.clinicalAccessDetails = auditInfo;

        const { pin, ...safeRider } = rider;
        const unlockedSession = {
            ...session,
            rider: safeRider,
            clinicalAccessDetails: auditInfo
        };

        console.log(`[BREAKGLASS] Clinical access granted for ${riderId} by ${auditMeta.accessorName} at ${auditMeta.facility}`);

        res.json({
            success: true,
            message: 'Clinical emergency access granted and audit log committed.',
            session: unlockedSession,
            audit: auditInfo
        });
    } catch (err) {
        console.error('Break-glass Error:', err);
        res.status(500).json({ success: false, message: 'Failed to process clinical emergency access' });
    }
});

// ── Serve emergency.html for /emergency/* paths ───────────────────────────────
app.get('/emergency/:sessionId', (req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, 'emergency.html'));
});

// ── Serve Privacy & Terms Clean Routes ─────────────────────────────────────────
app.get('/privacy', (req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, 'privacy.html'));
});

app.get('/terms', (req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, 'terms.html'));
});

app.get(['/consent', '/disclaimer'], (req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, 'consent.html'));
});

// ── Automated Follow-up High-Accuracy GPS Alert Endpoint ──────────────────
app.post('/api/emergency/:sessionId/update-gps', emergencyGpsLimiter, async (req, res) => {
    try {
        const key = req.params.sessionId;
        let session = emergencySessions.get(key);
        if (!session && !isNaN(key)) session = emergencySessions.get(parseInt(key, 10));
        if (!session) return res.status(404).json({ success: false, message: 'Emergency session not found' });

        const { latitude, longitude, address, locationName } = req.body || {};
        const lat = parseFloat(latitude);
        const lng = parseFloat(longitude);

        // Strict numeric & geographic boundary validation
        if (isNaN(lat) || isNaN(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
            return res.status(400).json({ success: false, message: 'Valid geographic coordinates required (-90..90, -180..180)' });
        }

        // Sanitize human-readable address: alphanumeric, spaces and basic punctuation only, max 80 chars
        const rawAddr = address || locationName;
        const safeAddress = typeof rawAddr === 'string'
            ? rawAddr.replace(/[^\w\s,.-]/gi, '').slice(0, 80).trim()
            : '';

        session.location = {
            name: safeAddress || `${lat.toFixed(5)}, ${lng.toFixed(5)}`,
            latitude: lat,
            longitude: lng,
            type: 'device_gps',
            updatedAt: new Date().toISOString()
        };

        // Send one-time automated follow-up SMS with exact Google Maps pin
        if (!session.gpsAlertSent) {
            session.gpsAlertSent = true;
            const rider = dbHelpers.getRiderById(session.riderId) || session.rider;
            const contacts = Array.isArray(rider.emergencyContacts) ? [...rider.emergencyContacts] : [];
            if (rider.emergencyContact && typeof rider.emergencyContact === 'object') contacts.push(rider.emergencyContact);
            if (rider.emergencyContactPhone) contacts.push({ name: rider.emergencyContactName || 'Emergency Contact', phone: rider.emergencyContactPhone });

            const mapsLink = `https://maps.google.com/?q=${lat.toFixed(6)},${lng.toFixed(6)}`;
            const place = safeAddress ? ` near ${safeAddress}` : '';
            const victimName = rider.fullName || rider.name || 'Your relative';
            const msg = `📍 LIVE GPS LOCATION: Exact crash site coordinates captured for ${victimName}${place}. Google Maps pin: ${mapsLink}`;

            const seen = new Set();
            for (const contact of contacts) {
                if (contact && contact.phone) {
                    const p = String(contact.phone).trim();
                    if (p && !seen.has(p)) {
                        seen.add(p);
                        sendSMS(p, msg).catch(e => console.error('[GPS-SMS-ERR]', e.message));
                    }
                }
            }
            console.log(`[SOS-GPS] Automated GPS coordinates sent to ${seen.size} emergency contacts for ${session.riderId}`);
        }

        res.json({ success: true, location: session.location });
    } catch (err) {
        console.error('Update GPS Error:', err);
        res.status(500).json({ success: false, message: 'Server error' });
    }
});

// ── Emergency SOS Alert Endpoint (Session-Bound) ───────────────────────────
// POST /api/sos/:idOrSession  — alerts next of kin via SMS
app.post(['/api/sos/:idOrSession', '/api/sos/:riderId'], authLimiter, async (req, res) => {
    try {
        const param = req.params.idOrSession || req.params.riderId;
        let targetRider = null;
        let session = emergencySessions.get(param);
        if (!session && !isNaN(param)) session = emergencySessions.get(parseInt(param, 10));

        if (session) {
            targetRider = dbHelpers.getRiderById(session.riderId) || session.rider;
        } else {
            // Verify there is an active session for this riderId or caller is authenticated
            let hasActiveSession = false;
            for (const [_, s] of emergencySessions.entries()) {
                if (s && (s.riderId === param || s.sessionId === param || s.numericId === param)) {
                    hasActiveSession = true;
                    targetRider = dbHelpers.getRiderById(s.riderId) || s.rider;
                    break;
                }
            }
            if (!hasActiveSession) {
                const callerRiderId = req.user?.riderId;
                if (callerRiderId === param || req.user?.role === 'admin') {
                    targetRider = dbHelpers.getRiderById(param);
                }
            }
        }
        
        if (!targetRider) {
            return res.status(403).json({ success: false, message: 'Active emergency session required to trigger SOS alert.' });
        }
        
        const contacts = targetRider.emergencyContacts || [];
        if (contacts.length === 0 && targetRider.emergencyContact) contacts.push(targetRider.emergencyContact);
        
        if (contacts.length === 0) {
            return res.status(400).json({ success: false, message: 'No emergency contact on file for this profile.' });
        }

        const victimName = targetRider.fullName || targetRider.name || 'Citizen';
        const message = `🚨 URGENT: Someone has just accessed the Emergency Medical Profile for ${victimName}. If this is unexpected, please try contacting them immediately.`;
        
        for (const contact of contacts) {
            if (contact && contact.phone) {
                await sendSMS(contact.phone, message).catch(() => {});
            }
        }

        res.json({ success: true, message: 'Emergency SOS sent successfully.' });
    } catch (err) {
        console.error('SOS Error:', err);
        res.status(500).json({ success: false, message: 'Failed to send SOS' });
    }
});

// Update Profile
app.post('/api/profile/update/:riderId', authenticateToken, upload.fields([
    { name: 'passportPhoto', maxCount: 1 },
    { name: 'licenseDoc', maxCount: 1 },
    { name: 'insuranceDoc', maxCount: 1 },
    { name: 'bikePapers', maxCount: 1 },
    { name: 'ninDoc', maxCount: 1 },
    { name: 'advanceDirectiveDoc', maxCount: 1 },
    { name: 'healthInsuranceDoc', maxCount: 1 }
]), verifyUploadedMagicBytes, async (req, res) => {
    try {
        const riderId = req.params.riderId;
        const targetRider = dbHelpers.getRiderById(riderId) || dbHelpers.findRiderByQuery(riderId);
        if (!targetRider) return res.status(404).json({ success: false, message: 'Profile not found' });
        
        const userRiderId = String(req.user.riderId || '').trim().toUpperCase();
        const targetRiderId = String(targetRider.riderId || riderId).trim().toUpperCase();
        const isOwner = userRiderId && userRiderId === targetRiderId;
        const isAdmin = req.user.role === 'admin';
        const isAssigneeAgent = req.user.role === 'agent' && (
            (targetRider.registeredBy && targetRider.registeredBy === req.user.agentId) ||
            (targetRider.agentPhone && targetRider.agentPhone === req.user.phone) ||
            (targetRider.agentId && targetRider.agentId === req.user.agentId)
        );

        if (!isOwner && !isAdmin && !isAssigneeAgent) {
            return res.status(403).json({ success: false, message: 'Unauthorized profile update' });
        }
        const rider = targetRider;
        
        const { name, bloodType, allergies, emergencyContactName, emergencyContactPhone, licenseNumber, licenseExpiry, insuranceNumber, insuranceExpiry, ninNumber, bikeBrand, bikeModel, bikeColor, ownershipType, plateNumber, refusesBloodTransfusion, advanceDirectiveStatement, conditions, medications, immunizations, height, weight, gender, dateOfBirth, identifyingMarks, primaryDoctorName, primaryDoctorPhone, hospitalPreference, surgeries, recentVitals, communicationNeeds, healthInsuranceProvider, healthInsurancePolicy, organDonor, donorRestrictions } = req.body;
        
        if (name && typeof name === 'string' && name.trim() !== '') {
            rider.name = name.trim();
        }
        
        rider.documents = rider.documents || {};
        
        // Update documents
        if (req.files && req.files.passportPhoto) {
            rider.documents.passportPhoto = { url: `/uploads/${req.files.passportPhoto[0].filename}` };
        }
        
        const docFields = ['licenseDoc', 'insuranceDoc', 'bikePapers', 'ninDoc', 'advanceDirectiveDoc', 'healthInsuranceDoc'];
        const docNumbers = { licenseDoc: licenseNumber, insuranceDoc: insuranceNumber, ninDoc: ninNumber };
        const docExpirations = { licenseDoc: licenseExpiry, insuranceDoc: insuranceExpiry };
        
        docFields.forEach(field => {
            if (req.files && req.files[field]) {
                rider.documents[field] = {
                    url: `/uploads/${req.files[field][0].filename}`,
                    number: docNumbers[field] || (rider.documents[field]?.number || ''),
                    uploadDate: new Date().toISOString().split('T')[0],
                    expiryDate: docExpirations[field] || (rider.documents[field]?.expiryDate || '')
                };
            } else if (rider.documents[field]) {
                if (docNumbers[field]) rider.documents[field].number = docNumbers[field];
                if (docExpirations[field]) rider.documents[field].expiryDate = docExpirations[field];
            }
        });
        
        // Update Vehicle Info
        if (bikeBrand || bikeModel || bikeColor || ownershipType || plateNumber) {
            rider.vehicle = rider.vehicle || { type: rider.vehicleType || 'motorcycle' };
            if (bikeBrand) rider.vehicle.brand = bikeBrand;
            if (bikeModel) rider.vehicle.model = bikeModel;
            if (bikeColor) rider.vehicle.color = bikeColor;
            if (ownershipType) rider.vehicle.ownershipType = ownershipType;
            if (plateNumber) {
                rider.vehicle.plateNumber = plateNumber;
                rider.plateNumber = plateNumber; // Sync root level
            }
            
            // Backward compat
            rider.bike = rider.bike || {};
            if (bikeBrand) rider.bike.brand = bikeBrand;
            if (bikeModel) rider.bike.model = bikeModel;
            if (bikeColor) rider.bike.color = bikeColor;
            if (ownershipType) rider.bike.ownershipType = ownershipType;
            if (plateNumber) rider.bike.plateNumber = plateNumber;
        }
        
        // Update medical
        rider.medical = rider.medical || {};
        if (bloodType) rider.medical.bloodGroup = bloodType;
        if (allergies !== undefined) {
            rider.medical.allergies = allergies;
            rider.allergies = allergies;
        }
        if (refusesBloodTransfusion !== undefined) {
            rider.medical.refusesBloodTransfusion = refusesBloodTransfusion === 'true' || refusesBloodTransfusion === true;
        }
        if (advanceDirectiveStatement !== undefined) {
            rider.medical.advanceDirectiveStatement = advanceDirectiveStatement;
        }
        if (conditions !== undefined) rider.medical.conditions = conditions;
        if (medications !== undefined) rider.medical.medications = medications;
        if (immunizations !== undefined) rider.medical.immunizations = immunizations;
        if (height !== undefined) rider.medical.height = height;
        if (weight !== undefined) rider.medical.weight = weight;
        if (gender !== undefined) rider.medical.gender = gender;
        if (dateOfBirth !== undefined) rider.medical.dateOfBirth = dateOfBirth;
        if (identifyingMarks !== undefined) rider.medical.identifyingMarks = identifyingMarks;
        if (primaryDoctorName !== undefined) rider.medical.primaryDoctorName = primaryDoctorName;
        if (primaryDoctorPhone !== undefined) rider.medical.primaryDoctorPhone = primaryDoctorPhone;
        if (hospitalPreference !== undefined) rider.medical.hospitalPreference = hospitalPreference;
        if (surgeries !== undefined) rider.medical.surgeries = surgeries;
        if (recentVitals !== undefined) rider.medical.recentVitals = recentVitals;
        if (communicationNeeds !== undefined) rider.medical.communicationNeeds = communicationNeeds;
        if (healthInsuranceProvider !== undefined) rider.medical.healthInsuranceProvider = healthInsuranceProvider;
        if (healthInsurancePolicy !== undefined) rider.medical.healthInsurancePolicy = healthInsurancePolicy;
        if (organDonor !== undefined) rider.medical.organDonor = organDonor === 'true' || organDonor === true;
        if (donorRestrictions !== undefined) rider.medical.donorRestrictions = donorRestrictions;
        
        // Update emergency contacts
        let newContacts = [];
        const { emergencyContactsStr } = req.body;
        try { if (emergencyContactsStr) newContacts = JSON.parse(emergencyContactsStr); } catch(e) {}
        
        if (newContacts.length > 0) {
            rider.emergencyContacts = newContacts;
            rider.emergencyContact = newContacts[0];
        } else {
            rider.emergencyContact = rider.emergencyContact || {};
            if (emergencyContactName) rider.emergencyContact.name = emergencyContactName;
            if (emergencyContactPhone) rider.emergencyContact.phone = emergencyContactPhone;
        }
        
        dbHelpers.updateRider(riderId, rider);
        saveToGoogleSheets(rider);
        
        res.json({ success: true, message: 'Profile updated' });
    } catch (err) {
        console.error('Profile Update Error:', err);
        res.status(500).json({ success: false, message: 'Failed to update profile: ' + (err.message || err) });
    }
});

app.get('/api/verify/:query', verifyLimiter, (req, res) => {
    const query = String(req.params.query || '').toLowerCase().trim();
    const rider = dbHelpers.findRiderByQuery(query);
    if (!rider) {
        return res.json({ success: false, message: 'Rider not found' });
    }

    // Check if caller is authenticated owner or admin
    let isOwnerOrAdmin = false;
    let isAdmin = false;
    const candidateTokens = getAuthTokens(req, 'admin_token');
    for (const tok of candidateTokens) {
        try {
            const user = jwt.verify(tok, JWT_SECRET, { algorithms: ['HS256'] });
            if (user) {
                if (user.role === 'admin') {
                    isAdmin = true;
                    isOwnerOrAdmin = true;
                    break;
                } else if (user.role === 'agent' || user.riderId === rider.riderId) {
                    isOwnerOrAdmin = true;
                    break;
                }
            }
        } catch (e) {}
    }

    if (isOwnerOrAdmin) {
        const safeRider = { ...rider, cvv: generateCardCvv(rider.riderId) };
        delete safeRider.pin;
        return res.json({ 
            success: true, 
            rider: safeRider, 
            isLevel1: false, 
            isAdmin, 
            isOwner: !isAdmin, 
            paystackPublicKey: process.env.PAYSTACK_PUBLIC_KEY 
        });
    }

    // Strip sensitive data for Level 1 access (Public scan / Unauthenticated lookup)
    const level1Rider = {
        name: rider.name,
        phone: maskPhoneNumber(rider.phone),
        maskedPhone: maskPhoneNumber(rider.phone),
        riderId: rider.riderId,
        cvv: generateCardCvv(rider.riderId),
        userType: rider.userType || 'driver',
        status: rider.status,
        expiryDate: rider.expiryDate,
        vehicleType: rider.vehicleType,
        safety: rider.safety,
        vehicle: rider.vehicle,
        bike: rider.bike,
        emergencyContact: rider.emergencyContact,
        paymentRequested: rider.paymentRequested,
        allergies: (rider.medical && rider.medical.allergies) || rider.allergies || rider.riderAllergies || 'None',
        dob: '',
        medical: { 
            bloodGroup: (rider.medical && rider.medical.bloodGroup) || '---',
            genotype: (rider.medical && rider.medical.genotype) || '---',
            allergies: (rider.medical && rider.medical.allergies) || rider.allergies || rider.riderAllergies || 'None',
            dateOfBirth: '',
            refusesBloodTransfusion: rider.medical ? !!rider.medical.refusesBloodTransfusion : false
        },
        // Only include passport photo, hide all other documents and expiry dates
        documents: rider.documents && rider.documents.passportPhoto ? { passportPhoto: rider.documents.passportPhoto } : {}
    };
    res.json({ success: true, rider: level1Rider, isLevel1: true, paystackPublicKey: process.env.PAYSTACK_PUBLIC_KEY });
});

// Unlock Endpoint for Public Profile (Level 2) - Protected by Authentication or PIN
app.post('/api/verify/:query/unlock', authLimiter, async (req, res) => {
    const query = String(req.params.query || '').toLowerCase().trim();
    const rider = dbHelpers.findRiderByQuery(query);
    if (!rider) {
        return res.status(404).json({ success: false, message: 'Rider not found' });
    }

    // Check if caller is authenticated owner or admin via token
    let isAuthorized = false;
    const unlockTokens = getAuthTokens(req, 'admin_token');
    for (const tok of unlockTokens) {
        try {
            const user = jwt.verify(tok, JWT_SECRET, { algorithms: ['HS256'] });
            if (user && (user.riderId === rider.riderId || user.role === 'admin' || user.role === 'agent')) {
                isAuthorized = true;
                break;
            }
        } catch (e) {}
    }

    // If not authenticated via token, check if PIN was submitted in request body
    if (!isAuthorized) {
        const inputPin = req.body && req.body.pin ? String(req.body.pin).trim() : null;
        if (inputPin && rider.pin) {
            const isPinMatch = await bcrypt.compare(inputPin, rider.pin);
            if (isPinMatch) {
                isAuthorized = true;
            }
        }
    }

    if (!isAuthorized) {
        return res.status(401).json({ success: false, message: 'Authentication required. Please provide valid credentials or owner PIN to unlock full profile details.' });
    }

    const { pin, ...safeRiderData } = rider;
    if (safeRiderData.medical) {
        if (!safeRiderData.medical.allergies && (rider.allergies || rider.riderAllergies)) {
            safeRiderData.medical.allergies = rider.allergies || rider.riderAllergies;
        }
    } else if (rider.allergies || rider.riderAllergies) {
        safeRiderData.medical = {
            allergies: rider.allergies || rider.riderAllergies,
            bloodGroup: rider.bloodType || '---',
            genotype: rider.genotype || '---'
        };
    }
    safeRiderData.allergies = (safeRiderData.medical && safeRiderData.medical.allergies) || rider.allergies || rider.riderAllergies || 'None';
    const unlockIp = getClientIp(req);
    const unlockLoc = await traceIpToLocation(unlockIp);
    dbHelpers.logAccess(rider.riderId, unlockIp, req.headers['user-agent'] || '', unlockLoc, { accessType: 'level2_unlock', reason: 'Level 2 Authenticated Unlock' });
    res.json({ success: true, rider: safeRiderData });
});

// --- OTP Cache for PIN Reset (With Anti-Brute-Force Limiters) ---
const otpStore = new Map(); // phone -> { otp, expiresAt, attempts }

app.post('/api/rider/forgot-pin', otpRequestLimiter, async (req, res) => {
    const { loginId, phone } = req.body || {};
    const identifier = String(loginId || phone || '').trim();
    const rider = dbHelpers.getRiderByPhone(identifier) || dbHelpers.getRiderById(identifier);
    
    if (!rider) {
        // Return uniform success to prevent telephone enumeration attacks
        return res.json({ success: true, message: 'If the account exists, an OTP will be sent to the registered phone number.' });
    }

    const targetPhone = rider.phone;
    const otp = crypto.randomInt(100000, 999999).toString(); // Cryptographically secure 6-digit OTP
    const expiresAt = Date.now() + 10 * 60 * 1000; // 10 minutes

    otpStore.set(targetPhone, { otp, expiresAt, attempts: 0 });

    // Send SMS
    const msg = `Your Regularise PIN reset OTP is ${otp}. It expires in 10 minutes.`;
    await sendSMS(targetPhone, msg);
    
    res.json({ success: true, message: 'If the account exists, an OTP will be sent to the registered phone number.' });
});

app.post('/api/rider/verify-otp', otpVerifyLimiter, (req, res) => {
    const { loginId, phone, otp } = req.body || {};
    const identifier = String(loginId || phone || '').trim();
    const inputOtp = String(otp || '').trim();
    const rider = dbHelpers.getRiderByPhone(identifier) || dbHelpers.getRiderById(identifier);
    const targetPhone = rider ? rider.phone : identifier;

    const record = otpStore.get(targetPhone);

    if (!record) {
        return res.status(400).json({ success: false, message: 'No OTP requested or expired' });
    }

    if (Date.now() > record.expiresAt) {
        otpStore.delete(targetPhone);
        return res.status(400).json({ success: false, message: 'OTP expired. Please request a new one.' });
    }

    record.attempts = (record.attempts || 0) + 1;
    if (record.attempts > 5) {
        otpStore.delete(targetPhone);
        return res.status(429).json({ success: false, message: 'Too many incorrect attempts. OTP has been invalidated.' });
    }

    if (record.otp !== inputOtp) {
        return res.status(400).json({ success: false, message: 'Invalid OTP' });
    }

    res.json({ success: true, message: 'OTP verified' });
});

app.post('/api/rider/reset-pin', otpVerifyLimiter, async (req, res) => {
    const { loginId, phone, otp, newPin } = req.body || {};
    const identifier = String(loginId || phone || '').trim();
    const inputOtp = String(otp || '').trim();
    const pinStr = String(newPin || '').trim();
    const rider = dbHelpers.getRiderByPhone(identifier) || dbHelpers.getRiderById(identifier);
    
    if (!rider) {
        return res.status(404).json({ success: false, message: 'User not found' });
    }
    const targetPhone = rider.phone;

    const record = otpStore.get(targetPhone);

    if (!record || Date.now() > record.expiresAt || record.otp !== inputOtp) {
        return res.status(400).json({ success: false, message: 'Invalid or expired OTP' });
    }

    if (!/^\d{4}$/.test(pinStr)) {
        return res.status(400).json({ success: false, message: 'PIN must be exactly 4 numeric digits' });
    }

    try {
        const salt = await bcrypt.genSalt(10);
        const hashedPin = await bcrypt.hash(pinStr, salt);

        rider.pin = hashedPin;
        dbHelpers.updateRider(rider.riderId, rider);
        
        // Invalidate OTP immediately upon successful consumption
        otpStore.delete(targetPhone);

        res.json({ success: true, message: 'PIN updated successfully' });
    } catch (err) {
        console.error("PIN reset error:", err.message);
        res.status(500).json({ success: false, message: IS_PRODUCTION ? 'Failed to reset PIN' : err.message });
    }
});

// User Login Endpoint
app.post('/api/rider/login', authLimiter, async (req, res) => {
    const { loginId, phone, pin } = req.body || {};
    const identifier = String(loginId || phone || '').trim();
    const inputPin = String(pin || '').trim();

    if (!identifier || !inputPin) {
        return res.status(400).json({ success: false, message: 'Login ID / Phone and PIN are required.' });
    }
    
    const rider = dbHelpers.getRiderByPhone(identifier) || dbHelpers.getRiderById(identifier) || dbHelpers.findRiderByQuery(identifier);
    
    if (!rider) {
        return res.status(401).json({ success: false, message: 'Invalid Phone Number, User ID or PIN' });
    }

    if (!rider.pin) {
        return res.status(401).json({ success: false, message: 'No PIN set for this account. Please register again.' });
    }

    try {
        const isMatch = await bcrypt.compare(inputPin, rider.pin);
        if (isMatch) {
            rider.tokenVersion = (rider.tokenVersion || 0) + 1;
            dbHelpers.updateRider(rider.riderId, rider);

            // Log login
            const loginIp = getClientIp(req);
            const loginLoc = await traceIpToLocation(loginIp);
            dbHelpers.logAccess(rider.riderId, loginIp, req.headers['user-agent'] || '', loginLoc, { accessType: 'owner_login', reason: 'Owner Login' });

            const token = jwt.sign({ riderId: rider.riderId, tokenVersion: rider.tokenVersion }, JWT_SECRET, { expiresIn: '24h' });
            setAuthCookie(res, 'auth_token', token, 24 * 60 * 60 * 1000);
            res.json({ success: true, riderId: rider.riderId, token });
        } else {
            res.status(401).json({ success: false, message: 'Invalid phone number or PIN' });
        }
    } catch (error) {
        console.error("Login error:", error.message);
        res.status(500).json({ success: false, message: IS_PRODUCTION ? 'Internal authentication error' : error.message });
    }
});

// Waitlist Registration (With Email Verification & Input Sanitization)
app.post('/api/waitlist', apiLimiter, [
    body('email').optional({ checkFalsy: true }).isEmail().normalizeEmail().withMessage('Please provide a valid email address'),
    body('phone').optional({ checkFalsy: true }).trim().isLength({ min: 10, max: 15 }).withMessage('Phone number must be between 10 and 15 digits')
], (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ success: false, message: errors.array()[0].msg });
    }
    const { email, phone, wantsWhatsapp } = req.body;
    
    if (!email && !phone) {
        return res.status(400).json({ success: false, message: 'Please provide either an email or a phone number.' });
    }

    try {
        dbHelpers.insertWaitlist({ email, phone, wantsWhatsapp });
        res.json({ success: true, message: 'Successfully added to the waitlist!' });
    } catch (err) {
        console.error('Waitlist error:', err.message);
        res.status(500).json({ success: false, message: IS_PRODUCTION ? 'Failed to process waitlist entry' : err.message });
    }
});

// 2. Register
app.post('/api/register', registrationLimiter, [
    body('name').trim().notEmpty().withMessage('Name is required').escape(),
    body('phone').trim().isNumeric().withMessage('Phone must be numeric').isLength({ min: 10, max: 15 }).withMessage('Invalid phone length'),
    body('pin').isLength({ min: 4, max: 4 }).isNumeric().withMessage('PIN must be exactly 4 digits'),
    body('plateNumber').optional({ checkFalsy: true }).trim().escape()
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ success: false, message: errors.array()[0].msg });
    }

    try {
        const { name, phone, altPhone, address, dob, nationality, plateNumber, pin, vehicleType, bloodType, allergies, emergencyContactName, emergencyContactPhone, emergencyContactsStr, userType, freeToken, hp_check, website_hp } = req.body;

        // 1. Anti-Bot Honeypot Trap
        if (hp_check || website_hp) {
            console.warn(`[SECURITY] Registration honeypot triggered from IP ${getClientIp(req)}`);
            return res.status(403).json({ success: false, message: 'Registration verification error.' });
        }

        // 2. Anti-Probe & Dummy Account Shield
        const cleanName = String(name || '').trim();
        const cleanPhone = String(phone || '').trim();

        const isTestName = /^(test|zztest|qa\s*probe|probe|dummy|sample|fake|tester|t\d*)\b/i.test(cleanName);
        const isTestPhone = /^(080000000\d{2}|080991122\d{2}|080770000\d{2}|08099990001|08099330011|08011111111|08022222222)$/.test(cleanPhone);

        if (isTestName || isTestPhone) {
            console.warn(`[SECURITY] Blocked probe registration: Name="${cleanName}" Phone="${cleanPhone}" IP=${getClientIp(req)}`);
            return res.status(400).json({ 
                success: false, 
                message: 'Invalid registration details. Please provide authentic identification details.' 
            });
        }

        let emergencyContacts = [];
        try { if (emergencyContactsStr) emergencyContacts = JSON.parse(emergencyContactsStr); } catch(e) {}
        if (emergencyContacts.length === 0 && emergencyContactName) {
            emergencyContacts.push({ name: emergencyContactName, phone: emergencyContactPhone });
        }
        
        if (dbHelpers.getRiderByPhone(phone)) {
            return res.status(400).json({ success: false, message: 'Phone number already registered' });
        }

        const clientIp = getClientIp(req);
        let isFreeRegistration = false;

        if (freeToken) {
            const validation = dbHelpers.claimOrValidateFreeLink(freeToken, clientIp);
            if (!validation.valid) {
                return res.status(400).json({ success: false, message: validation.message });
            }
            isFreeRegistration = true;
        }

        // Hash the PIN
        const salt = await bcrypt.genSalt(10);
        const hashedPin = await bcrypt.hash(pin, salt);

        const riderId = `SID-${crypto.randomInt(100000, 999999)}`;
        const reference = isFreeRegistration ? `FREE-${Date.now()}` : `PAY-${Date.now()}-${crypto.randomInt(100, 999)}`;
        let authorizationUrl = null;

        if (!isFreeRegistration) {
            const baseUrl = process.env.BASE_URL || `${req.protocol}://${req.get('host')}`;
            const callbackUrl = `${baseUrl}/upload-docs.html?id=${encodeURIComponent(riderId)}&ref=${encodeURIComponent(reference)}&type=${encodeURIComponent(vehicleType || '')}&userType=${encodeURIComponent(userType || '')}`;
            try {
                authorizationUrl = await initializePaystackPayment({
                    email: `${cleanPhone}@riderid.com`,
                    amountKobo: 5000 * 100,
                    reference,
                    callbackUrl,
                    metadata: { riderId, name: cleanName, phone: cleanPhone }
                });
            } catch (payErr) {
                console.error('Paystack Register Init Error:', payErr.response ? payErr.response.data : payErr.message);
                return res.status(502).json({ success: false, message: 'Could not connect to Paystack checkout. Please try again.' });
            }
        }
        
        const expiry = new Date();
        expiry.setMonth(expiry.getMonth() + 12);

        const newRider = {
            riderId, name, phone, altPhone, address, dob, nationality: nationality || 'Nigerian', plateNumber: plateNumber || '',
            pin: hashedPin,
            userType: userType || 'driver',
            registrationDate: new Date().toISOString().split('T')[0],
            expiryDate: isFreeRegistration ? expiry.toISOString().split('T')[0] : null,
            vehicleType: vehicleType || (userType === 'non-driver' ? null : 'motorcycle'),
            bike: {
                plateNumber: plateNumber || ''
            },
            vehicle: {
                type: vehicleType || (userType === 'non-driver' ? null : 'motorcycle'),
                plateNumber: plateNumber || ''
            },
            documents: {}, 
            medical: {
                bloodGroup: bloodType || '',
                allergies: allergies || 'None'
            },
            emergencyContacts: emergencyContacts,
            emergencyContact: emergencyContacts[0] || {
                name: emergencyContactName || '',
                phone: emergencyContactPhone || ''
            },
            safety: {
                sosEnabled: false,
                theftStatus: 'Safe'
            },
            status: isFreeRegistration ? 'Active' : 'Pending',
            isFree: isFreeRegistration,
            reference 
        };
        newRider.tokenVersion = 1;
        dbHelpers.insertRider(newRider);

        if (isFreeRegistration && freeToken) {
            dbHelpers.useFreeLink(freeToken, riderId, clientIp);
        }

        const token = jwt.sign({ riderId, tokenVersion: 1 }, JWT_SECRET, { expiresIn: '24h' });
        setAuthCookie(res, 'auth_token', token, 24 * 60 * 60 * 1000);

        res.json({
            success: true, riderId, reference, token, isFree: isFreeRegistration,
            authorizationUrl,
            paystackPublicKey: process.env.PAYSTACK_PUBLIC_KEY
        });
    } catch (error) {
        res.status(500).json({ success: false, message: 'Registration failed' });
    }
});

// Request Card or Sticker
app.post('/api/rider/request', authenticateToken, (req, res) => {
    try {
        const { type } = req.body;
        if (!type || (type !== 'card' && type !== 'sticker')) {
            return res.status(400).json({ success: false, message: 'Invalid request type' });
        }
        dbHelpers.insertRequest(req.user.riderId, type);
        res.json({ success: true, message: `${type} request submitted successfully.` });
    } catch (error) {
        console.error("Request error:", error);
        res.status(500).json({ success: false, message: 'Failed to submit request' });
    }
});

// 3. Post-Payment Update
app.post('/api/rider/update', authenticateToken, upload.fields([
    { name: 'passportPhoto', maxCount: 1 },
    { name: 'licenseDoc', maxCount: 1 },
    { name: 'bikePapers', maxCount: 1 },
    { name: 'proofOfOwnership', maxCount: 1 },
    { name: 'insuranceDoc', maxCount: 1 },
    { name: 'ninDoc', maxCount: 1 },
    { name: 'medicalDirectiveDoc', maxCount: 1 },
    { name: 'healthInsuranceDoc', maxCount: 1 }
]), verifyUploadedMagicBytes, async (req, res) => {
    try {
        const { 
            reference, 
            // Rider's own medical
            riderBloodGroup, riderGenotype, riderAllergies, riderHospital, conditions, medications, immunizations, height, weight, gender, dateOfBirth, nationality, identifyingMarks, primaryDoctorName, primaryDoctorPhone, surgeries, recentVitals, communicationNeeds, healthInsuranceProvider, healthInsurancePolicy, organDonor, donorRestrictions,
            // Emergency contact
            emergencyName, emergencyPhone, emergencyRel, emergencyAltPhone,
            bloodGroup, genotype,
            // Bike
            bikeBrand, bikeModel, bikeColor, ownershipType,
            // Doc numbers
            licenseNumber, insuranceNumber, ninNumber,
            // Onboarding essentials
            address, altPhone, plateNumber
        } = req.body;
        
        // Use the authenticated riderId from JWT, NOT the request body
        const riderId = req.user.riderId;
        const rider = dbHelpers.getRiderById(riderId);
        if (!rider) return res.status(404).json({ success: false, message: 'Rider not found' });

        // Verify payment before allowing update if not already active
        if (rider.status !== 'Active') {
            const isPaid = await verifyPaystackPayment(reference || rider.reference);
            if (!isPaid) {
                return res.status(401).json({ success: false, message: 'Payment not verified. Please complete payment first.' });
            }
            rider.status = 'Active';
            const expiry = new Date();
            expiry.setMonth(expiry.getMonth() + 12);
            rider.expiryDate = expiry.toISOString().split('T')[0];
        }

        // Update Rider's Own Medical Info
        rider.medical = {
            bloodGroup: riderBloodGroup,
            genotype: riderGenotype,
            allergies: riderAllergies || 'None',
            hospitalPreference: riderHospital || '',
            conditions, medications, immunizations, height, weight, gender, dateOfBirth, identifyingMarks, primaryDoctorName, primaryDoctorPhone, surgeries, recentVitals, communicationNeeds, healthInsuranceProvider, healthInsurancePolicy, organDonor: organDonor === 'true' || organDonor === true, donorRestrictions
        };

        // Update core info from onboarding if provided
        if (address) rider.address = address;
        if (altPhone) rider.altPhone = altPhone;
        if (dateOfBirth) rider.dob = dateOfBirth;
        if (nationality) rider.nationality = nationality;
        if (plateNumber) rider.plateNumber = plateNumber;

        // Update Emergency Contact
        rider.emergencyContact = { 
            name: emergencyName, 
            phone: emergencyPhone,
            relationship: emergencyRel,
            secondaryPhone: emergencyAltPhone,
            bloodGroup,
            genotype
        };

        // Update Vehicle Info
        rider.vehicleType = req.body.vehicleType || req.body.type || rider.vehicleType || 'motorcycle';
        rider.vehicle = {
            type: rider.vehicleType,
            brand: bikeBrand || '',
            model: bikeModel || '',
            color: bikeColor || '',
            ownershipType: ownershipType || ''
        };
        // Backward compatibility mapping
        rider.bike = {
            brand: rider.vehicle.brand,
            model: rider.vehicle.model,
            color: rider.vehicle.color,
            ownershipType: rider.vehicle.ownershipType,
            plateNumber: rider.plateNumber
        };

        // Update Documents & Numbers
        const fieldNames = ['passportPhoto', 'licenseDoc', 'bikePapers', 'proofOfOwnership', 'insuranceDoc', 'ninDoc', 'medicalDirectiveDoc', 'healthInsuranceDoc'];
        const docNumbers = {
            licenseDoc: licenseNumber,
            insuranceDoc: insuranceNumber,
            ninDoc: ninNumber
        };
        const docExpirations = {
            licenseDoc: req.body.licenseExpiry,
            insuranceDoc: req.body.insuranceExpiry
        };

        fieldNames.forEach(field => {
            if (req.files && req.files[field]) {
                rider.documents[field] = {
                    url: `/uploads/${req.files[field][0].filename}`,
                    number: docNumbers[field] || '',
                    uploadDate: new Date().toISOString().split('T')[0],
                    expiryDate: docExpirations[field] || ''
                };
            } else if (rider.documents[field]) {
                if (docNumbers[field] !== undefined) rider.documents[field].number = docNumbers[field];
                if (docExpirations[field] !== undefined) rider.documents[field].expiryDate = docExpirations[field];
            }
        });



        dbHelpers.updateRider(riderId, rider);
        saveToGoogleSheets(rider); 

        res.json({ success: true, message: 'Profile completed successfully' });
    } catch (error) {
        console.error('Update Error:', error);
        res.status(500).json({ success: false, message: 'Update failed' });
    }
});

// Initialize Paystack Redirect Checkout (for paywall / profile payment requests)
app.post('/api/payment/initialize', paymentVerifyLimiter, async (req, res) => {
    try {
        const riderId = String((req.body && req.body.riderId) || '').trim();
        if (!riderId) {
            return res.status(400).json({ success: false, message: 'Rider ID is required.' });
        }
        const rider = dbHelpers.getRiderById(riderId) || dbHelpers.findRiderByQuery(riderId);
        if (!rider) {
            return res.status(404).json({ success: false, message: 'Rider record not found.' });
        }

        const reference = `MV-${Date.now()}-${crypto.randomInt(1000, 9999)}`;
        rider.reference = reference;
        dbHelpers.updateRider(rider.riderId, rider);

        const baseUrl = process.env.BASE_URL || `${req.protocol}://${req.get('host')}`;
        const callbackUrl = `${baseUrl}/profile.html?q=${encodeURIComponent(rider.riderId)}&status=success&ref=${encodeURIComponent(reference)}`;
        const email = `${String(rider.phone || 'user').replace(/\s+/g, '')}@riderid.com`;

        const authorizationUrl = await initializePaystackPayment({
            email,
            amountKobo: 5000 * 100,
            reference,
            callbackUrl,
            metadata: { riderId: rider.riderId }
        });

        res.json({ success: true, authorizationUrl, reference });
    } catch (err) {
        console.error('Paystack Initialize Error:', err.response ? err.response.data : err.message);
        res.status(502).json({ success: false, message: 'Could not initialize Paystack checkout. Please try again.' });
    }
});

// 4. Verify Payment (Rate Limited & Authenticated / Reference-Protected)
app.post('/api/payment/verify', paymentVerifyLimiter, async (req, res) => {
    const { reference, riderId } = req.body || {};
    const ref = String(reference || '').trim();
    if (!ref) {
        return res.status(400).json({ success: false, message: 'Payment reference is required.' });
    }
    try {
        const rider = dbHelpers.findByReference(ref) || (riderId ? dbHelpers.getRiderById(String(riderId).trim()) : null);
        if (!rider) return res.status(404).json({ success: false, message: 'Rider record not found.' });

        // Ensure reference strictly matches if rider was looked up by ID
        if (rider.reference && rider.reference !== ref) {
            return res.status(400).json({ success: false, message: 'Payment reference does not match this account.' });
        }

        // If caller is authenticated, ensure they cannot verify another rider's account (unless admin)
        const authTokens = getAuthTokens(req, 'auth_token');
        for (const token of authTokens) {
            try {
                const user = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
                if (user && user.role !== 'admin' && user.riderId && user.riderId !== rider.riderId) {
                    return res.status(403).json({ success: false, message: 'Unauthorized: Cannot verify payment for another account.' });
                }
            } catch (_) {}
        }

        const isPaid = await verifyPaystackPayment(ref);
        if (isPaid) {
            rider.status = 'Active';
            delete rider.paymentRequested;
            const expiry = new Date();
            expiry.setMonth(expiry.getMonth() + 12);
            rider.expiryDate = expiry.toISOString().split('T')[0];
            dbHelpers.updateRider(rider.riderId, rider);
            saveToGoogleSheets(rider);
            res.json({ success: true, message: 'Payment verified' });
        } else {
            res.status(400).json({ success: false, message: 'Payment verification failed' });
        }
    } catch (error) {
        console.error('Payment verify error:', error.message);
        res.status(500).json({ success: false, message: IS_PRODUCTION ? 'Verification failed' : error.message });
    }
});

// ── Webhook Signature Verification (Paystack) ──────────────────────────────
app.post('/api/payment/webhook', async (req, res) => {
    try {
        const signature = req.headers['x-paystack-signature'];
        const secret = process.env.PAYSTACK_SECRET_KEY;
        if (!signature || !secret) {
            console.warn('[SECURITY] Webhook signature or secret unconfigured/missing');
            return res.status(401).send('Webhook authentication unconfigured');
        }

        const rawBody = req.rawBody || Buffer.from(JSON.stringify(req.body));
        const hash = crypto.createHmac('sha512', secret).update(rawBody).digest('hex');
        
        const sigBuf = Buffer.from(signature, 'utf8');
        const hashBuf = Buffer.from(hash, 'utf8');
        if (sigBuf.length !== hashBuf.length || !crypto.timingSafeEqual(sigBuf, hashBuf)) {
            console.warn('[SECURITY] Paystack webhook signature mismatch detected');
            return res.status(400).send('Invalid webhook signature');
        }

        const event = req.body;
        if (event && event.event === 'charge.success') {
            const data = event.data || {};
            const reference = data.reference;
            const riderId = data.metadata?.riderId;

            const rider = (riderId ? dbHelpers.getRiderById(riderId) : null) || dbHelpers.findByReference(reference);
            if (rider) {
                rider.status = 'Active';
                delete rider.paymentRequested;
                const expiry = new Date();
                expiry.setMonth(expiry.getMonth() + 12);
                rider.expiryDate = expiry.toISOString().split('T')[0];
                dbHelpers.updateRider(rider.riderId, rider);
                saveToGoogleSheets(rider);
                console.log(`[PAYMENT-WEBHOOK] Automated payment confirmed for ${rider.riderId} (Ref: ${reference})`);
            }
        }

        res.sendStatus(200);
    } catch (err) {
        console.error('[PAYMENT-WEBHOOK] Handler error:', err.message);
        res.status(500).send('Webhook error');
    }
});

// Security & Emergency Endpoints
app.post('/api/riders/:id/emergency-link', authenticateToken, (req, res) => {
    try {
        if (req.user.riderId !== req.params.id && req.user.role !== 'admin') {
            return res.status(403).json({ success: false, message: 'Unauthorized' });
        }
        const linkId = dbHelpers.createEmergencyLink(req.params.id);
        const url = `${req.protocol}://${req.get('host')}/api/emergency/onetime/${linkId}`;
        res.json({ success: true, link: url });
    } catch (e) {
        console.error('Create link error:', e.message);
        res.status(500).json({ success: false, message: 'Failed to create link' });
    }
});

app.get('/api/emergency/onetime/:linkId', async (req, res) => {
    const link = dbHelpers.consumeEmergencyLink(req.params.linkId);
    if (link) {
        const linkIp = getClientIp(req);
        const linkLoc = await traceIpToLocation(linkIp);
        dbHelpers.logAccess(link.riderId, linkIp, req.headers['user-agent'] || '', linkLoc, { accessType: 'emergency_link_view', reason: 'One-Time Emergency Link' });
        
        const sessionId = generateSessionId();
        const numericId = sessionId.split('-')[2];
        const session = {
            riderId: link.riderId,
            createdAt: new Date().toISOString(),
            status: 'active'
        };
        emergencySessions.set(sessionId, session);
        emergencySessions.set(numericId, session);
        
        res.redirect(`/emergency/${numericId}`);
    } else {
        res.status(404).send('Invalid or expired emergency link.');
    }
});

app.get('/api/riders/:id/access-logs', authenticateToken, (req, res) => {
    try {
        const targetRider = dbHelpers.getRiderById(req.params.id);
        if (!targetRider) return res.status(404).json({ success: false, message: 'Rider not found' });

        const isOwner = req.user.riderId === req.params.id;
        const isAdmin = req.user.role === 'admin';
        const isAssigneeAgent = req.user.role === 'agent' && (
            (targetRider.registeredBy && targetRider.registeredBy === req.user.agentId) ||
            (targetRider.agentPhone && targetRider.agentPhone === req.user.phone) ||
            (targetRider.agentId && targetRider.agentId === req.user.agentId)
        );

        if (!isOwner && !isAdmin && !isAssigneeAgent) {
            return res.status(403).json({ success: false, message: 'Unauthorized' });
        }
        const logs = dbHelpers.getAccessLogs(req.params.id);
        res.json({ success: true, logs });
    } catch (e) {
        console.error('Fetch logs error:', e.message);
        res.status(500).json({ success: false, message: 'Failed to fetch logs' });
    }
});

// 5. Change PIN Route
app.post('/api/rider/change-pin', authenticateToken, async (req, res) => {
    try {
        const { currentPin, newPin } = req.body || {};
        const riderId = req.user.riderId;
        const rider = dbHelpers.getRiderById(riderId);

        if (!rider) return res.status(404).json({ success: false, message: 'Rider not found' });
        
        const isMatch = await bcrypt.compare(String(currentPin || ''), rider.pin);
        if (!isMatch) {
            return res.status(400).json({ success: false, message: 'Current PIN is incorrect' });
        }

        if (!/^\d{4}$/.test(String(newPin || ''))) {
            return res.status(400).json({ success: false, message: 'New PIN must be exactly 4 numeric digits' });
        }

        const salt = await bcrypt.genSalt(10);
        rider.pin = await bcrypt.hash(String(newPin), salt);
        dbHelpers.updateRider(riderId, rider);

        res.json({ success: true, message: 'PIN updated successfully' });
    } catch (err) {
        console.error('Change PIN error:', err.message);
        res.status(500).json({ success: false, message: 'Failed to update PIN' });
    }
});

// Admin Request Payment Endpoint (Protected by authenticateAdminToken)
app.post('/api/admin/request-payment/:riderId', authenticateAdminToken, async (req, res) => {
    try {
        const riderId = req.params.riderId;
        const rider = dbHelpers.getRiderById(riderId);
        
        if (!rider) {
            return res.status(404).json({ success: false, message: 'Rider not found' });
        }
        
        if (rider.status !== 'Pending') {
            return res.status(400).json({ success: false, message: 'User is not Pending' });
        }
        
        rider.paymentRequested = true;
        dbHelpers.updateRider(riderId, rider);
        
        res.json({ success: true, message: 'Payment request pushed to user profile successfully' });
    } catch (error) {
        res.status(500).json({ success: false, error: IS_PRODUCTION ? 'Failed to process payment request' : error.message });
    }
});

function ensureRider71447() {
    try {
        const bcrypt = require('bcryptjs');
        const existing = dbHelpers.getRiderById('RID-71447') || dbHelpers.getRiderByPhone('08079506543');
        if (!existing) {
            console.log('[STARTUP] Seeding and Restoring RID-71447 (TIMILEYIN OLADIPUPO)...');
            const rider71447 = {
                riderId: 'RID-71447',
                name: 'TIMILEYIN OLADIPUPO',
                fullName: 'TIMILEYIN OLADIPUPO',
                phone: '08079506543',
                pin: bcrypt.hashSync('1234', 10),
                plateNumber: 'JKG-213-AJ',
                status: 'Active',
                userType: 'driver',
                vehicleType: 'motorcycle',
                bike: {
                    plateNumber: 'JKG-213-AJ',
                    brand: 'TVS',
                    model: 'Motorcycle',
                    color: 'Red/Black',
                    ownershipType: 'Owned'
                },
                vehicle: {
                    type: 'motorcycle',
                    plateNumber: 'JKG-213-AJ',
                    brand: 'TVS',
                    model: 'Motorcycle',
                    color: 'Red/Black',
                    ownershipType: 'Owned'
                },
                medical: {
                    bloodGroup: 'O+',
                    genotype: 'AA',
                    allergies: 'None'
                },
                emergencyContact: {
                    name: 'Joy Oladipupo',
                    phone: '08032352737',
                    relationship: 'Family'
                },
                emergencyContacts: [
                    {
                        name: 'Joy Oladipupo',
                        phone: '08032352737',
                        relationship: 'Family'
                    },
                    {
                        name: 'Dorcas Oladipupo',
                        phone: '09058233466',
                        relationship: 'Family'
                    }
                ],
                safety: {
                    sosEnabled: true,
                    theftStatus: 'Safe'
                },
                documents: {
                    passportPhoto: {
                        url: '/uploads/passport-RID-71447.png'
                    }
                },
                expiryDate: '2028-12-31',
                createdAt: new Date().toISOString()
            };
            dbHelpers.insertRider(rider71447);
            console.log('[STARTUP] RID-71447 successfully restored!');
        } else if (existing.status !== 'Active') {
            existing.status = 'Active';
            if (!existing.expiryDate) existing.expiryDate = '2028-12-31';
            dbHelpers.updateRider(existing.riderId, existing);
            console.log('[STARTUP] RID-71447 status ensured Active!');
        }
    } catch (err) {
        console.error('[STARTUP] Failed to check/restore RID-71447:', err.message);
    }
}

ensureRider71447();

// ── API 404 HANDLER ─────────────────────────────────────────────────────────────
app.use('/api', (req, res) => {
    res.status(404).json({ success: false, message: 'API endpoint not found' });
});

// ── CENTRAL ERROR HANDLER ───────────────────────────────────────────────────────
// Sanitizes 500 errors in production to avoid exposing stack traces or internals
app.use((err, req, res, next) => {
    const status = err.status || err.statusCode || 500;
    if (!IS_PRODUCTION) {
        console.error('[UNCAUGHT ERROR]', err);
    } else {
        console.error('[SERVER ERROR]', err.message || 'Internal server error');
    }

    if (res.headersSent) {
        return next(err);
    }

    res.status(status).json({
        success: false,
        message: (IS_PRODUCTION && status === 500) 
            ? 'An unexpected server error occurred.' 
            : (err.message || 'Internal server error')
    });
});

if (require.main === module) {
    app.listen(PORT, '0.0.0.0', () => {
        console.log(`Server running at http://127.0.0.1:${PORT}`);
    });
}

module.exports = { app, traceIpToLocation, reverseGeocodeCoords };


