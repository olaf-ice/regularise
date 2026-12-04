const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { encryptData, decryptData, isEncrypted } = require('./crypto');

// Secure parsing helper
function parseSecureData(rawData) {
    if (isEncrypted(rawData)) {
        return JSON.parse(decryptData(rawData));
    }
    return JSON.parse(rawData);
}

const IS_PRODUCTION = process.env.NODE_ENV === 'production';
const DATA_DIR = IS_PRODUCTION ? '/data' : path.join(__dirname, '..');
const DB_FILE = path.join(DATA_DIR, 'riders.db');
const OLD_JSON_FILE = path.join(DATA_DIR, 'server/riders.json');

// Ensure directory exists
if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
}

const db = new Database(DB_FILE);

// Initialize tables
db.exec(`
  CREATE TABLE IF NOT EXISTS riders (
    riderId TEXT PRIMARY KEY,
    phone TEXT UNIQUE NOT NULL,
    pin TEXT NOT NULL,
    data JSON NOT NULL
  );
  CREATE TABLE IF NOT EXISTS agents (
    agentId TEXT PRIMARY KEY,
    phone TEXT UNIQUE NOT NULL,
    pin TEXT NOT NULL,
    data JSON NOT NULL
  );
  CREATE TABLE IF NOT EXISTS waitlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT,
    phone TEXT,
    wantsWhatsapp INTEGER,
    timestamp TEXT
  );
  CREATE TABLE IF NOT EXISTS access_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    riderId TEXT NOT NULL,
    ip TEXT,
    userAgent TEXT,
    location TEXT,
    timestamp TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS emergency_links (
    linkId TEXT PRIMARY KEY,
    riderId TEXT NOT NULL,
    createdAt TEXT NOT NULL,
    used INTEGER DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    riderId TEXT NOT NULL,
    type TEXT NOT NULL CHECK(type IN ('card','sticker')),
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','handled')),
    createdAt TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS free_registration_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT UNIQUE NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    createdAt TEXT NOT NULL,
    claimedAt TEXT,
    claimedIp TEXT,
    usedAt TEXT,
    usedIp TEXT,
    riderId TEXT,
    notes TEXT
  );
  CREATE TABLE IF NOT EXISTS verified_hospitals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hospitalId TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    odsCode TEXT,
    state TEXT NOT NULL,
    city TEXT NOT NULL,
    address TEXT NOT NULL,
    phone TEXT NOT NULL,
    altPhone TEXT,
    email TEXT,
    ambulanceLine TEXT,
    isEmergency247 INTEGER DEFAULT 1,
    traumaLevel TEXT DEFAULT 'Level 1 Comprehensive Trauma',
    capabilities TEXT,
    latitude REAL,
    longitude REAL,
    status TEXT DEFAULT 'verified',
    accreditedBy TEXT DEFAULT 'MyVault Emergency Network',
    contactPerson TEXT,
    notes TEXT,
    createdAt TEXT NOT NULL,
    updatedAt TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_riders_phone ON riders(phone);
  CREATE INDEX IF NOT EXISTS idx_agents_phone ON agents(phone);
  CREATE INDEX IF NOT EXISTS idx_access_logs_riderId ON access_logs(riderId);
  CREATE INDEX IF NOT EXISTS idx_access_logs_timestamp ON access_logs(timestamp);
  CREATE INDEX IF NOT EXISTS idx_emergency_links_riderId ON emergency_links(riderId);
  CREATE INDEX IF NOT EXISTS idx_free_links_token ON free_registration_links(token);
  CREATE INDEX IF NOT EXISTS idx_free_links_status ON free_registration_links(status);
`);

// Dynamic schema migration: ensure plateNumber and reference columns exist on riders for indexed lookups
try {
    const riderCols = db.prepare("PRAGMA table_info(riders)").all().map(c => c.name);
    if (!riderCols.includes('plateNumber')) {
        db.exec("ALTER TABLE riders ADD COLUMN plateNumber TEXT DEFAULT ''");
        db.exec("CREATE INDEX IF NOT EXISTS idx_riders_plateNumber ON riders(plateNumber)");
    }
    if (!riderCols.includes('reference')) {
        db.exec("ALTER TABLE riders ADD COLUMN reference TEXT DEFAULT ''");
        db.exec("CREATE INDEX IF NOT EXISTS idx_riders_reference ON riders(reference)");
    }
    // Backfill any empty plateNumber or reference values
    const backfillRows = db.prepare("SELECT riderId, data, plateNumber, reference FROM riders WHERE plateNumber = '' OR plateNumber IS NULL OR reference = '' OR reference IS NULL").all();
    if (backfillRows.length > 0) {
        const updateStmt = db.prepare("UPDATE riders SET plateNumber = COALESCE(?, plateNumber), reference = COALESCE(?, reference) WHERE riderId = ?");
        for (const row of backfillRows) {
            try {
                const parsed = parseSecureData(row.data);
                const pNum = parsed.plateNumber || parsed.bike?.plateNumber || parsed.vehicle?.plateNumber || '';
                const ref = parsed.reference || '';
                updateStmt.run(pNum, ref, row.riderId);
            } catch (_) {}
        }
    }
} catch (err) {
    console.warn('Note on riders plateNumber/reference schema migration:', err.message);
}

// Dynamic schema migration: ensure enhanced clinical audit columns exist in access_logs
try {
    const existingCols = db.prepare("PRAGMA table_info(access_logs)").all().map(c => c.name);
    const colsToAdd = [
        { name: 'accessType', type: "TEXT DEFAULT 'public_scan'" },
        { name: 'accessorName', type: "TEXT" },
        { name: 'facility', type: "TEXT" },
        { name: 'role', type: "TEXT" },
        { name: 'reason', type: "TEXT" },
        { name: 'accessorPhone', type: "TEXT" },
        { name: 'flagStatus', type: "TEXT DEFAULT 'normal'" },
        { name: 'adminNotes', type: "TEXT" }
    ];
    for (const col of colsToAdd) {
        if (!existingCols.includes(col.name)) {
            db.exec(`ALTER TABLE access_logs ADD COLUMN ${col.name} ${col.type}`);
        }
    }
} catch (err) {
    console.warn('Note on access_logs schema migration:', err.message);
}

// Migration script

// Seed default accredited flagship hospitals across Nigeria if table is empty
try {
    const hospCount = db.prepare('SELECT COUNT(*) as count FROM verified_hospitals').get().count;
    if (hospCount === 0) {
        const seedHospitals = [
            {
                hospitalId: 'HOSP-UCH-01',
                name: 'University College Hospital (UCH) Ibadan',
                type: 'Teaching Hospital',
                odsCode: 'FAC-NG-UCH01',
                state: 'Oyo',
                city: 'Ibadan',
                address: 'Queen Elizabeth II Road, Mokola, Ibadan, Oyo State',
                phone: '08131733444',
                altPhone: '08033284567',
                email: 'er@uch-ibadan.org.ng',
                ambulanceLine: '08131733444',
                isEmergency247: 1,
                traumaLevel: 'Level 1 Comprehensive Trauma',
                capabilities: JSON.stringify(['24/7 Emergency Room', 'ICU / HDU', 'Blood Bank', 'Trauma Surgery', 'CT / MRI Imaging', 'Burn Care Unit', 'Ambulance Dispatch']),
                latitude: 7.4042,
                longitude: 3.9015,
                status: 'verified',
                accreditedBy: 'MyVault Emergency Network',
                contactPerson: 'Emergency Medicine Directorate',
                notes: 'Tertiary referral hospital with designated emergency resuscitation trauma wing.'
            },
            {
                hospitalId: 'HOSP-LUTH-02',
                name: 'Lagos University Teaching Hospital (LUTH)',
                type: 'Teaching Hospital',
                odsCode: 'FAC-NG-LUTH02',
                state: 'Lagos',
                city: 'Idi-Araba, Surulere',
                address: 'Ishaga Road, Idi-Araba, Surulere, Lagos State',
                phone: '08033005844',
                altPhone: '08055667788',
                email: 'trauma@luth.gov.ng',
                ambulanceLine: '08033005844',
                isEmergency247: 1,
                traumaLevel: 'Level 1 Comprehensive Trauma',
                capabilities: JSON.stringify(['24/7 Emergency Room', 'ICU / HDU', 'Blood Bank', 'Trauma Surgery', 'CT / MRI Imaging', 'Ambulance Dispatch', 'Burn Care Unit']),
                latitude: 6.5186,
                longitude: 3.3564,
                status: 'verified',
                accreditedBy: 'MyVault Emergency Network',
                contactPerson: 'Accident & Emergency Directorate',
                notes: 'Primary tertiary emergency center for Lagos mainland and metropolis.'
            },
            {
                hospitalId: 'HOSP-NHA-03',
                name: 'National Hospital Abuja',
                type: 'Federal Medical Centre',
                odsCode: 'FAC-NG-NHA03',
                state: 'FCT Abuja',
                city: 'Central Business District',
                address: 'Plot 132, Central Business District (CBD), Garki, Abuja',
                phone: '08039794000',
                altPhone: '08039794001',
                email: 'er-desk@nationalhospital.gov.ng',
                ambulanceLine: '08039794001',
                isEmergency247: 1,
                traumaLevel: 'Level 1 Comprehensive Trauma',
                capabilities: JSON.stringify(['24/7 Emergency Room', 'ICU / HDU', 'Blood Bank', 'Trauma Surgery', 'CT / MRI Imaging', 'Burn Care Unit', 'Ambulance Dispatch', 'Helipad']),
                latitude: 9.0433,
                longitude: 7.4641,
                status: 'verified',
                accreditedBy: 'MyVault Emergency Network',
                contactPerson: 'National Trauma Center HOD',
                notes: 'Federal capital territory Level 1 Trauma Center with dedicated helicopter landing pad.'
            },
            {
                hospitalId: 'HOSP-FMCE-04',
                name: 'Federal Medical Centre (FMC) Ebute Metta',
                type: 'Federal Medical Centre',
                odsCode: 'FAC-NG-FMCE04',
                state: 'Lagos',
                city: 'Ebute Metta',
                address: 'Railway Compound, Ebute Metta, Lagos State',
                phone: '08023154876',
                altPhone: '08023154877',
                email: 'emergency@fmcem.gov.ng',
                ambulanceLine: '08023154876',
                isEmergency247: 1,
                traumaLevel: 'Level 2 Major Trauma',
                capabilities: JSON.stringify(['24/7 Emergency Room', 'ICU / HDU', 'Blood Bank', 'Trauma Surgery', 'CT / MRI Imaging', 'Ambulance Dispatch']),
                latitude: 6.4895,
                longitude: 3.3765,
                status: 'verified',
                accreditedBy: 'MyVault Emergency Network',
                contactPerson: 'Clinical Services Desk',
                notes: 'Modernized federal facility with active emergency and trauma response team.'
            },
            {
                hospitalId: 'HOSP-AKTH-05',
                name: 'Aminu Kano Teaching Hospital (AKTH)',
                type: 'Teaching Hospital',
                odsCode: 'FAC-NG-AKTH05',
                state: 'Kano',
                city: 'Kano',
                address: 'Zaria Road, Tarauni, Kano State',
                phone: '08036495522',
                altPhone: '08036495523',
                email: 'trauma@akth.org.ng',
                ambulanceLine: '08036495522',
                isEmergency247: 1,
                traumaLevel: 'Level 1 Comprehensive Trauma',
                capabilities: JSON.stringify(['24/7 Emergency Room', 'ICU / HDU', 'Blood Bank', 'Trauma Surgery', 'CT / MRI Imaging', 'Ambulance Dispatch']),
                latitude: 11.9614,
                longitude: 8.5391,
                status: 'verified',
                accreditedBy: 'MyVault Emergency Network',
                contactPerson: 'Emergency Admissions Office',
                notes: 'Major trauma receiving center for Northern Nigeria.'
            },
            {
                hospitalId: 'HOSP-UPTH-06',
                name: 'University of Port Harcourt Teaching Hospital (UPTH)',
                type: 'Teaching Hospital',
                odsCode: 'FAC-NG-UPTH06',
                state: 'Rivers',
                city: 'Port Harcourt',
                address: 'East-West Road, Port Harcourt, Rivers State',
                phone: '084777888',
                altPhone: '08038889999',
                email: 'er@upth.org.ng',
                ambulanceLine: '08038889999',
                isEmergency247: 1,
                traumaLevel: 'Level 1 Comprehensive Trauma',
                capabilities: JSON.stringify(['24/7 Emergency Room', 'ICU / HDU', 'Blood Bank', 'Trauma Surgery', 'CT / MRI Imaging', 'Ambulance Dispatch']),
                latitude: 4.9012,
                longitude: 6.9248,
                status: 'verified',
                accreditedBy: 'MyVault Emergency Network',
                contactPerson: 'Accident Center Registrar',
                notes: 'Regional trauma resuscitation and surgical center for Rivers State.'
            },
            {
                hospitalId: 'HOSP-RED-07',
                name: 'Reddington Hospital Victoria Island',
                type: 'Specialist Private Hospital',
                odsCode: 'FAC-NG-RED07',
                state: 'Lagos',
                city: 'Victoria Island',
                address: '12 Idowu Martins St, Victoria Island, Lagos',
                phone: '08128008188',
                altPhone: '08128008189',
                email: 'er@reddingtonhospital.com',
                ambulanceLine: '08128008188',
                isEmergency247: 1,
                traumaLevel: 'Level 2 Major Trauma',
                capabilities: JSON.stringify(['24/7 Emergency Room', 'ICU / HDU', 'Blood Bank', 'Trauma Surgery', 'CT / MRI Imaging', 'Ambulance Dispatch']),
                latitude: 6.4326,
                longitude: 3.4259,
                status: 'verified',
                accreditedBy: 'MyVault Emergency Network',
                contactPerson: 'Private Emergency Admissions',
                notes: 'Specialist private trauma and emergency center.'
            },
            {
                hospitalId: 'HOSP-CED-08',
                name: 'Cedarcrest Hospital Abuja',
                type: 'Trauma Center',
                odsCode: 'FAC-NG-CED08',
                state: 'FCT Abuja',
                city: 'Apo',
                address: 'Plot 118, Apo Resettlement Zone E, Gudu, Abuja',
                phone: '08093557788',
                altPhone: '08093557789',
                email: 'emergency@cedarcresthospitals.com',
                ambulanceLine: '08093557788',
                isEmergency247: 1,
                traumaLevel: 'Level 1 Comprehensive Trauma',
                capabilities: JSON.stringify(['24/7 Emergency Room', 'ICU / HDU', 'Blood Bank', 'Trauma Surgery', 'CT / MRI Imaging', 'Helipad', 'Ambulance Dispatch']),
                latitude: 9.0084,
                longitude: 7.4912,
                status: 'verified',
                accreditedBy: 'MyVault Emergency Network',
                contactPerson: 'Orthopedic & Trauma Lead',
                notes: 'Specialized orthopedic, surgical, and emergency trauma center in Abuja.'
            }
        ];

        const now = new Date().toISOString();
        const insertStmt = db.prepare(`
            INSERT INTO verified_hospitals (
                hospitalId, name, type, odsCode, state, city, address, phone, altPhone, email, ambulanceLine,
                isEmergency247, traumaLevel, capabilities, latitude, longitude, status, accreditedBy, contactPerson, notes, createdAt, updatedAt
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);

        for (const h of seedHospitals) {
            insertStmt.run(
                h.hospitalId, h.name, h.type, h.odsCode, h.state, h.city, h.address, h.phone, h.altPhone || '',
                h.email || '', h.ambulanceLine || h.phone, h.isEmergency247, h.traumaLevel, h.capabilities,
                h.latitude, h.longitude, h.status, h.accreditedBy, h.contactPerson || '', h.notes || '',
                now, now
            );
        }
        console.log(`[DB] Successfully seeded ${seedHospitals.length} verified flagship hospitals.`);
    }

    // Dynamic data cleanup: Ensure no stale ministry/authority affiliations in existing DB records
    db.prepare(`UPDATE verified_hospitals SET accreditedBy = 'MyVault Emergency Network' WHERE accreditedBy LIKE '%FMOH%' OR accreditedBy LIKE '%NHIA%' OR accreditedBy LIKE '%HEFAMAA%' OR accreditedBy LIKE '%Ministry%'`).run();
} catch (e) {
    console.warn('Note on verified_hospitals seeding:', e.message);
}

if (fs.existsSync(OLD_JSON_FILE)) {
    try {
        console.log('Migrating data from riders.json to riders.db...');
        const rawData = fs.readFileSync(OLD_JSON_FILE, 'utf8');
        const ridersList = JSON.parse(rawData);

        const insertStmt = db.prepare('INSERT OR IGNORE INTO riders (riderId, phone, pin, data) VALUES (?, ?, ?, ?)');
        const insertMany = db.transaction((riders) => {
            for (const rider of riders) {
                insertStmt.run(rider.riderId, rider.phone, rider.pin || '', JSON.stringify(rider));
            }
        });

        insertMany(ridersList);
        console.log('Migration complete. Renaming riders.json to riders.json.backup');
        fs.renameSync(OLD_JSON_FILE, OLD_JSON_FILE + '.backup');
    } catch (err) {
        console.error('Migration failed:', err);
    }
}

// Database helper functions
const dbHelpers = {
    insertRider: (rider) => {
        const pNum = rider.plateNumber || rider.bike?.plateNumber || rider.vehicle?.plateNumber || '';
        const stmt = db.prepare('INSERT INTO riders (riderId, phone, pin, data, plateNumber, reference) VALUES (?, ?, ?, ?, ?, ?)');
        stmt.run(rider.riderId, rider.phone, rider.pin, encryptData(JSON.stringify(rider)), pNum, rider.reference || '');
    },
    updateRider: (riderId, riderData) => {
        const pNum = riderData.plateNumber || riderData.bike?.plateNumber || riderData.vehicle?.plateNumber || '';
        const stmt = db.prepare('UPDATE riders SET data = ?, pin = ?, phone = ?, plateNumber = ?, reference = ? WHERE riderId = ?');
        stmt.run(encryptData(JSON.stringify(riderData)), riderData.pin, riderData.phone || '', pNum, riderData.reference || '', riderId);
    },
    insertWaitlist: (entry) => {
        const stmt = db.prepare('INSERT INTO waitlist (email, phone, wantsWhatsapp, timestamp) VALUES (?, ?, ?, ?)');
        stmt.run(entry.email || '', entry.phone || '', entry.wantsWhatsapp ? 1 : 0, entry.timestamp || new Date().toISOString());
    },
    getRiderById: (riderId) => {
        if (!riderId) return null;
        const stmt = db.prepare('SELECT * FROM riders WHERE riderId = ?');
        let row = stmt.get(riderId);
        if (!row && !riderId.startsWith('RID-') && !riderId.startsWith('SID-')) {
            row = stmt.get(`RID-${riderId}`) || stmt.get(`SID-${riderId}`);
        }
        return row ? parseSecureData(row.data) : null;
    },
    getRiderByPhone: (phone) => {
        const stmt = db.prepare('SELECT * FROM riders WHERE phone = ?');
        const row = stmt.get(phone);
        return row ? parseSecureData(row.data) : null;
    },
    findRiderByQuery: (query) => {
        if (!query) return null;
        const raw = String(query).trim();
        const q = raw.toLowerCase().replace(/[\s-]/g, '');

        // 1. Indexed lookup by exact Rider ID / prefixed ID
        let row = db.prepare('SELECT * FROM riders WHERE riderId = ?').get(raw);
        if (!row && !raw.startsWith('RID-') && !raw.startsWith('SID-')) {
            row = db.prepare('SELECT * FROM riders WHERE riderId = ? OR riderId = ?').get(`RID-${raw}`, `SID-${raw}`);
        }
        if (row) return parseSecureData(row.data);

        // 2. Indexed lookup by Phone
        row = db.prepare('SELECT * FROM riders WHERE phone = ?').get(raw);
        if (row) return parseSecureData(row.data);

        // 3. Indexed lookup by Plate Number
        row = db.prepare('SELECT * FROM riders WHERE plateNumber = ?').get(raw);
        if (row) return parseSecureData(row.data);

        // 4. Bounded scan (up to 300 rows) with normalized comparison to prevent DoS
        const stmt = db.prepare('SELECT * FROM riders LIMIT 300');
        for (const r of stmt.iterate()) {
            const data = parseSecureData(r.data);
            const rId = data.riderId ? data.riderId.toLowerCase().replace(/[\s-]/g, '') : '';
            const rIdBare = rId.replace(/^(rid|sid)/, '');
            const pNum = data.plateNumber ? data.plateNumber.toLowerCase().replace(/[\s-]/g, '') : '';
            const ph = data.phone ? data.phone.toLowerCase().replace(/[\s-]/g, '') : '';

            if (rId === q || rIdBare === q || pNum === q || ph === q) {
                return data;
            }
        }
        return null;
    },
    findByReference: (reference) => {
        if (!reference) return null;
        const ref = String(reference).trim();
        // 1. Indexed lookup by reference column
        const row = db.prepare('SELECT * FROM riders WHERE reference = ?').get(ref);
        if (row) return parseSecureData(row.data);

        // 2. Fallback bounded scan (up to 200 rows) for any unmigrated records
        const stmt = db.prepare('SELECT * FROM riders LIMIT 200');
        for (const r of stmt.iterate()) {
            const data = parseSecureData(r.data);
            if (data.reference === ref) {
                return data;
            }
        }
        return null;
    },
    getAllRiders: () => {
        const stmt = db.prepare('SELECT data FROM riders');
        const riders = [];
        for (const row of stmt.iterate()) {
            riders.push(parseSecureData(row.data));
        }
        return riders;
    },
    updateRiderStatus: (riderId, newStatus) => {
        const stmt = db.prepare('SELECT data, pin FROM riders WHERE riderId = ?');
        const row = stmt.get(riderId);
        if (row) {
            const data = parseSecureData(row.data);
            data.status = newStatus;
            const updateStmt = db.prepare('UPDATE riders SET data = ? WHERE riderId = ?');
            updateStmt.run(encryptData(JSON.stringify(data)), riderId);
            return data;
        }
        return null;
    },
    deleteRider: (riderId) => {
        const deleteTransaction = db.transaction(() => {
            db.prepare('DELETE FROM riders WHERE riderId = ?').run(riderId);
            db.prepare('DELETE FROM access_logs WHERE riderId = ?').run(riderId);
            db.prepare('DELETE FROM emergency_links WHERE riderId = ?').run(riderId);
            db.prepare('DELETE FROM requests WHERE riderId = ?').run(riderId);
        });
        deleteTransaction();
    },
    // Agent helper functions
    insertAgent: (agent) => {
        const stmt = db.prepare('INSERT INTO agents (agentId, phone, pin, data) VALUES (?, ?, ?, ?)');
        stmt.run(agent.agentId, agent.phone, agent.pin, encryptData(JSON.stringify(agent)));
    },
    updateAgent: (agentId, agentData) => {
        const stmt = db.prepare('UPDATE agents SET data = ?, pin = ? WHERE agentId = ?');
        stmt.run(encryptData(JSON.stringify(agentData)), agentData.pin, agentId);
    },
    getAgentById: (agentId) => {
        const stmt = db.prepare('SELECT * FROM agents WHERE agentId = ?');
        const row = stmt.get(agentId);
        return row ? parseSecureData(row.data) : null;
    },
    getAgentByPhone: (phone) => {
        const stmt = db.prepare('SELECT * FROM agents WHERE phone = ?');
        const row = stmt.get(phone);
        return row ? parseSecureData(row.data) : null;
    },
    getAllAgents: () => {
        const stmt = db.prepare('SELECT data FROM agents');
        const agents = [];
        for (const row of stmt.iterate()) {
            agents.push(parseSecureData(row.data));
        }
        return agents;
    },
    deleteAgent: (agentId) => {
        const stmt = db.prepare('DELETE FROM agents WHERE agentId = ?');
        stmt.run(agentId);
    },
    // Security & Emergency features
    logAccess: (riderId, ip, userAgent, location = '', meta = {}) => {
        try {
            const stmt = db.prepare(`
                INSERT INTO access_logs 
                (riderId, ip, userAgent, location, timestamp, accessType, accessorName, facility, role, reason, accessorPhone) 
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            `);
            const now = new Date().toISOString();
            const info = stmt.run(
                riderId, 
                ip || '', 
                userAgent || '', 
                location || '', 
                now,
                meta.accessType || 'public_scan',
                meta.accessorName || null,
                meta.facility || null,
                meta.role || null,
                meta.reason || null,
                meta.accessorPhone || null
            );
            return { id: info.lastInsertRowid, timestamp: now };
        } catch (e) {
            console.error('Error in logAccess:', e);
            return { id: null, timestamp: new Date().toISOString() };
        }
    },
    getAccessLogs: (riderId) => {
        const stmt = db.prepare('SELECT * FROM access_logs WHERE riderId = ? ORDER BY id DESC LIMIT 50');
        return stmt.all(riderId);
    },
    getAllAccessLogs: (options = {}) => {
        try {
            let query = `
                SELECT a.*, r.data as riderData
                FROM access_logs a
                LEFT JOIN riders r ON a.riderId = r.riderId
            `;
            const params = [];
            const conditions = [];

            if (options.type && options.type !== 'all') {
                conditions.push('a.accessType = ?');
                params.push(options.type);
            }
            if (options.flagStatus && options.flagStatus !== 'all') {
                conditions.push('a.flagStatus = ?');
                params.push(options.flagStatus);
            }
            if (options.riderId) {
                conditions.push('a.riderId = ?');
                params.push(options.riderId);
            }

            if (conditions.length > 0) {
                query += ' WHERE ' + conditions.join(' AND ');
            }

            query += ' ORDER BY a.id DESC LIMIT ?';
            params.push(parseInt(options.limit, 10) || 300);

            const rows = db.prepare(query).all(...params);
            return rows.map(row => {
                let citizenName = 'Unknown Patient';
                let citizenPhone = '';
                let citizenPhoto = '';
                if (row.riderData) {
                    try {
                        const parsed = parseSecureData(row.riderData);
                        citizenName = parsed.fullName || parsed.name || 'Unknown Patient';
                        citizenPhone = parsed.phone || parsed.emergencyContactPhone || '';
                        citizenPhoto = parsed.photo || '';
                    } catch (e) {}
                }
                delete row.riderData;
                return {
                    ...row,
                    citizenName,
                    citizenPhone,
                    citizenPhoto
                };
            });
        } catch (e) {
            console.error('Error in getAllAccessLogs:', e);
            return [];
        }
    },
    flagAccessLog: (id, flagStatus, adminNotes) => {
        try {
            const stmt = db.prepare('UPDATE access_logs SET flagStatus = ?, adminNotes = ? WHERE id = ?');
            stmt.run(flagStatus || 'normal', adminNotes || '', id);
            return true;
        } catch (e) {
            console.error('Error in flagAccessLog:', e);
            return false;
        }
    },
    createEmergencyLink: (riderId) => {
        const linkId = require('crypto').randomBytes(16).toString('hex');
        const stmt = db.prepare('INSERT INTO emergency_links (linkId, riderId, createdAt, used) VALUES (?, ?, ?, 0)');
        stmt.run(linkId, riderId, new Date().toISOString());
        return linkId;
    },
    consumeEmergencyLink: (linkId) => {
        const stmt = db.prepare('SELECT * FROM emergency_links WHERE linkId = ? AND used = 0');
        const link = stmt.get(linkId);
        if (link) {
            const updateStmt = db.prepare('UPDATE emergency_links SET used = 1 WHERE linkId = ?');
            updateStmt.run(linkId);
            return link;
        }
        return null;
    },
    getAnalyticsData: () => {
        const stmtRiders = db.prepare('SELECT data FROM riders');
        const registrations = [];
        for (const row of stmtRiders.iterate()) {
            const parsed = parseSecureData(row.data);
            if (parsed.registrationDate) {
                registrations.push(parsed.registrationDate);
            }
        }

        const stmtLogs = db.prepare('SELECT timestamp FROM access_logs');
        const scans = [];
        for (const row of stmtLogs.iterate()) {
            if (row.timestamp) {
                scans.push(row.timestamp.split('T')[0]);
            }
        }

        return { registrations, scans };
    },
    // Free Registration Links Helpers
    createFreeLinks: (count = 300, notes = '') => {
        const crypto = require('crypto');
        const insertStmt = db.prepare('INSERT INTO free_registration_links (token, status, createdAt, notes) VALUES (?, ?, ?, ?)');
        const now = new Date().toISOString();
        const createdTokens = [];

        const insertBatch = db.transaction((qty) => {
            for (let i = 0; i < qty; i++) {
                const token = 'FREE-' + crypto.randomBytes(12).toString('hex').toUpperCase();
                insertStmt.run(token, 'active', now, notes || `Batch generated ${now.split('T')[0]}`);
                createdTokens.push(token);
            }
        });

        insertBatch(count);
        return { count: createdTokens.length, createdAt: now, tokens: createdTokens };
    },
    getFreeLinks: ({ status = 'all', search = '', page = 1, limit = 50 } = {}) => {
        let sql = 'SELECT * FROM free_registration_links';
        const params = [];
        const conditions = [];

        if (status && status !== 'all') {
            conditions.push('status = ?');
            params.push(status);
        }

        if (search) {
            conditions.push('(token LIKE ? OR claimedIp LIKE ? OR usedIp LIKE ? OR riderId LIKE ? OR notes LIKE ?)');
            const s = `%${search}%`;
            params.push(s, s, s, s, s);
        }

        if (conditions.length > 0) {
            sql += ' WHERE ' + conditions.join(' AND ');
        }

        sql += ' ORDER BY id DESC';

        const countSql = sql.replace('SELECT *', 'SELECT COUNT(*) as total');
        const totalRow = db.prepare(countSql).get(...params);
        const total = totalRow ? totalRow.total : 0;

        const offset = (Math.max(1, page) - 1) * limit;
        sql += ' LIMIT ? OFFSET ?';
        params.push(limit, offset);

        const rows = db.prepare(sql).all(...params);
        return { rows, total, page: Number(page), limit: Number(limit), totalPages: Math.ceil(total / limit) || 1 };
    },
    getFreeLinkByToken: (token) => {
        if (!token) return null;
        const stmt = db.prepare('SELECT * FROM free_registration_links WHERE token = ?');
        return stmt.get(token) || null;
    },
    claimOrValidateFreeLink: (token, clientIp) => {
        if (!token) return { valid: false, message: 'No registration token provided.' };
        const stmt = db.prepare('SELECT * FROM free_registration_links WHERE token = ?');
        const link = stmt.get(token);

        if (!link) return { valid: false, message: 'Invalid registration link.' };
        if (link.status === 'used') return { valid: false, message: 'This registration link has already been used.' };
        if (link.status === 'nullified') return { valid: false, message: 'This link is no longer valid.' };

        const now = new Date().toISOString();
        const cleanIp = (clientIp || '').replace(/^.*:/, '');

        if (link.status === 'active' || !link.claimedIp) {
            const claimStmt = db.prepare('UPDATE free_registration_links SET status = ?, claimedAt = ?, claimedIp = ? WHERE id = ?');
            claimStmt.run('claimed', now, cleanIp, link.id);
            return { valid: true, link: { ...link, status: 'claimed', claimedIp: cleanIp } };
        }

        // No IP enforcement — valid as long as not used or nullified
        return { valid: true, link };
    },
    useFreeLink: (token, riderId, clientIp) => {
        if (!token) return { success: false, message: 'No token provided' };
        const link = dbHelpers.getFreeLinkByToken(token);
        if (!link) return { success: false, message: 'Invalid token' };
        if (link.status === 'used') return { success: false, message: 'Token already used' };
        if (link.status === 'nullified') return { success: false, message: 'Token nullified' };

        const now = new Date().toISOString();
        const useStmt = db.prepare('UPDATE free_registration_links SET status = ?, usedAt = ?, riderId = ? WHERE id = ?');
        useStmt.run('used', now, riderId, link.id);
        return { success: true };
    },
    deleteFreeLinks: ({ ids = [], clearUnused = false } = {}) => {
        if (clearUnused) {
            const stmt = db.prepare("DELETE FROM free_registration_links WHERE status IN ('active', 'claimed')");
            const result = stmt.run();
            return { deletedCount: result.changes };
        } else if (Array.isArray(ids) && ids.length > 0) {
            const placeholders = ids.map(() => '?').join(',');
            const stmt = db.prepare(`DELETE FROM free_registration_links WHERE id IN (${placeholders})`);
            const result = stmt.run(...ids);
            return { deletedCount: result.changes };
        }
        return { deletedCount: 0 };
    },
    getFreeLinksStats: () => {
        const total = db.prepare('SELECT COUNT(*) as count FROM free_registration_links').get().count;
        const active = db.prepare("SELECT COUNT(*) as count FROM free_registration_links WHERE status = 'active'").get().count;
        const claimed = db.prepare("SELECT COUNT(*) as count FROM free_registration_links WHERE status = 'claimed'").get().count;
        const used = db.prepare("SELECT COUNT(*) as count FROM free_registration_links WHERE status = 'used'").get().count;
        const nullified = db.prepare("SELECT COUNT(*) as count FROM free_registration_links WHERE status = 'nullified'").get().count;
        return { total, active, claimed, used, nullified };
    },
    // Request helper functions
    insertRequest: (riderId, type) => {
        const stmt = db.prepare('INSERT INTO requests (riderId, type, status, createdAt) VALUES (?, ?, ?, ?)');
        stmt.run(riderId, type, 'pending', new Date().toISOString());
    },
    getPendingRequestsCount: () => {
        const stmt = db.prepare("SELECT COUNT(*) as count FROM requests WHERE status = 'pending'");
        const row = stmt.get();
        return row ? row.count : 0;
    },
    
    // ── Verified Hospitals Helper Methods ──────────────────────
    insertHospital: (h) => {
        const now = new Date().toISOString();
        const hospitalId = h.hospitalId || ('HOSP-' + crypto.randomBytes(3).toString('hex').toUpperCase());
        const capabilities = Array.isArray(h.capabilities) ? JSON.stringify(h.capabilities) : (h.capabilities || '[]');
        const stmt = db.prepare(`
            INSERT INTO verified_hospitals (
                hospitalId, name, type, odsCode, state, city, address, phone, altPhone, email, ambulanceLine,
                isEmergency247, traumaLevel, capabilities, latitude, longitude, status, accreditedBy, contactPerson, notes, createdAt, updatedAt
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `);
        const result = stmt.run(
            hospitalId, h.name, h.type || 'General Hospital', h.odsCode || '', h.state, h.city || '',
            h.address, h.phone, h.altPhone || '', h.email || '', h.ambulanceLine || h.phone,
            h.isEmergency247 !== undefined ? (h.isEmergency247 ? 1 : 0) : 1,
            h.traumaLevel || 'Level 1 Comprehensive Trauma', capabilities,
            (h.latitude !== undefined && h.latitude !== '' && !isNaN(h.latitude)) ? parseFloat(h.latitude) : null,
            (h.longitude !== undefined && h.longitude !== '' && !isNaN(h.longitude)) ? parseFloat(h.longitude) : null,
            h.status || 'verified', h.accreditedBy || 'MyVault Emergency Network',
            h.contactPerson || '', h.notes || '', now, now
        );
        return { id: result.lastInsertRowid, hospitalId, ...h };
    },
    updateHospital: (id, h) => {
        const now = new Date().toISOString();
        const capabilities = h.capabilities ? (Array.isArray(h.capabilities) ? JSON.stringify(h.capabilities) : h.capabilities) : null;
        const stmt = db.prepare(`
            UPDATE verified_hospitals SET
                name = COALESCE(?, name),
                type = COALESCE(?, type),
                odsCode = COALESCE(?, odsCode),
                state = COALESCE(?, state),
                city = COALESCE(?, city),
                address = COALESCE(?, address),
                phone = COALESCE(?, phone),
                altPhone = COALESCE(?, altPhone),
                email = COALESCE(?, email),
                ambulanceLine = COALESCE(?, ambulanceLine),
                isEmergency247 = COALESCE(?, isEmergency247),
                traumaLevel = COALESCE(?, traumaLevel),
                capabilities = COALESCE(?, capabilities),
                latitude = COALESCE(?, latitude),
                longitude = COALESCE(?, longitude),
                status = COALESCE(?, status),
                accreditedBy = COALESCE(?, accreditedBy),
                contactPerson = COALESCE(?, contactPerson),
                notes = COALESCE(?, notes),
                updatedAt = ?
            WHERE id = ? OR hospitalId = ?
        `);
        stmt.run(
            h.name || null, h.type || null, h.odsCode || null, h.state || null, h.city || null,
            h.address || null, h.phone || null, h.altPhone || null, h.email || null, h.ambulanceLine || null,
            h.isEmergency247 !== undefined ? (h.isEmergency247 ? 1 : 0) : null,
            h.traumaLevel || null, capabilities,
            (h.latitude !== undefined && h.latitude !== '' && !isNaN(h.latitude)) ? parseFloat(h.latitude) : null,
            (h.longitude !== undefined && h.longitude !== '' && !isNaN(h.longitude)) ? parseFloat(h.longitude) : null,
            h.status || null, h.accreditedBy || null, h.contactPerson || null, h.notes || null,
            now, id, String(id)
        );
        return dbHelpers.getHospitalById(id) || dbHelpers.getHospitalByHospitalId(id);
    },
    deleteHospital: (id) => {
        const stmt = db.prepare('DELETE FROM verified_hospitals WHERE id = ? OR hospitalId = ?');
        const res = stmt.run(id, String(id));
        return { deleted: res.changes > 0 };
    },
    getHospitalById: (id) => {
        const stmt = db.prepare('SELECT * FROM verified_hospitals WHERE id = ?');
        const row = stmt.get(id);
        if (row && row.capabilities) {
            try { row.capabilities = JSON.parse(row.capabilities); } catch { row.capabilities = []; }
        }
        return row;
    },
    getHospitalByHospitalId: (hospitalId) => {
        const stmt = db.prepare('SELECT * FROM verified_hospitals WHERE hospitalId = ?');
        const row = stmt.get(hospitalId);
        if (row && row.capabilities) {
            try { row.capabilities = JSON.parse(row.capabilities); } catch { row.capabilities = []; }
        }
        return row;
    },
    getHospitals: ({ search = '', state = '', type = '', status = '', page = 1, limit = 50 } = {}) => {
        let whereClauses = [];
        let params = [];

        if (search) {
            const term = `%${search.trim().toLowerCase()}%`;
            whereClauses.push('(LOWER(name) LIKE ? OR LOWER(hospitalId) LIKE ? OR LOWER(odsCode) LIKE ? OR LOWER(city) LIKE ? OR LOWER(address) LIKE ? OR LOWER(phone) LIKE ?)');
            params.push(term, term, term, term, term, term);
        }
        if (state && state !== 'all') {
            whereClauses.push('LOWER(state) = LOWER(?)');
            params.push(state);
        }
        if (type && type !== 'all') {
            whereClauses.push('LOWER(type) = LOWER(?)');
            params.push(type);
        }
        if (status && status !== 'all') {
            whereClauses.push('status = ?');
            params.push(status);
        }

        const whereSQL = whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';
        const countStmt = db.prepare(`SELECT COUNT(*) as count FROM verified_hospitals ${whereSQL}`);
        const total = countStmt.get(...params).count;

        const offset = (Math.max(1, page) - 1) * limit;
        const listStmt = db.prepare(`
            SELECT * FROM verified_hospitals 
            ${whereSQL} 
            ORDER BY isEmergency247 DESC, name ASC 
            LIMIT ? OFFSET ?
        `);
        const rows = listStmt.all(...params, limit, offset);

        const hospitals = rows.map(r => {
            if (r.capabilities) {
                try { r.capabilities = JSON.parse(r.capabilities); } catch { r.capabilities = []; }
            } else {
                r.capabilities = [];
            }
            return r;
        });

        return {
            hospitals,
            pagination: {
                total,
                page: Math.max(1, page),
                limit,
                totalPages: Math.ceil(total / limit)
            }
        };
    },
    getHospitalsStats: () => {
        const total = db.prepare('SELECT COUNT(*) as count FROM verified_hospitals').get().count;
        const verified = db.prepare("SELECT COUNT(*) as count FROM verified_hospitals WHERE status = 'verified'").get().count;
        const emergency247 = db.prepare('SELECT COUNT(*) as count FROM verified_hospitals WHERE isEmergency247 = 1').get().count;
        const statesCount = db.prepare('SELECT COUNT(DISTINCT state) as count FROM verified_hospitals').get().count;
        const ambulanceCount = db.prepare("SELECT COUNT(*) as count FROM verified_hospitals WHERE ambulanceLine IS NOT NULL AND ambulanceLine != ''").get().count;
        return { total, verified, emergency247, statesCount, ambulanceCount };
    },
    getNearbyHospitals: (lat, lng, radiusKm = 60, limit = 10) => {
        if (!lat || !lng) return [];
        const stmt = db.prepare("SELECT * FROM verified_hospitals WHERE status = 'verified' AND latitude IS NOT NULL AND longitude IS NOT NULL");
        const rows = stmt.all();

        const R = 6371; // Earth radius in km
        const toRad = deg => (deg * Math.PI) / 180;

        const withDist = rows.map(h => {
            const dLat = toRad(h.latitude - lat);
            const dLon = toRad(h.longitude - lng);
            const a = Math.sin(dLat / 2) * Math.sin(dLat / 2) +
                      Math.cos(toRad(lat)) * Math.cos(toRad(h.latitude)) *
                      Math.sin(dLon / 2) * Math.sin(dLon / 2);
            const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
            const dist = R * c;

            if (h.capabilities) {
                try { h.capabilities = JSON.parse(h.capabilities); } catch { h.capabilities = []; }
            } else {
                h.capabilities = [];
            }

            return {
                ...h,
                distKm: Math.round(dist * 10) / 10
            };
        });

        return withDist
            .filter(h => h.distKm <= radiusKm)
            .sort((a, b) => a.distKm - b.distKm)
            .slice(0, limit);
    },

    getPendingRequests: () => {
        const stmt = db.prepare("SELECT * FROM requests WHERE status = 'pending' ORDER BY createdAt DESC");
        return stmt.all();
    }
};

module.exports = dbHelpers;
