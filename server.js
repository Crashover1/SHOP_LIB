// server.js
require('dotenv').config();
const path = require('path');
const fs = require('fs');
const express = require('express');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const http = require('http');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);

// Configuration
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change_this_secret';
const DB_FILE = path.join(__dirname, 'data', 'shop.db');
const IMAGES_DIR = path.join(__dirname, 'data', 'images');

// Ensure directories exist
if (!fs.existsSync(path.join(__dirname, 'data'))) {
  fs.mkdirSync(path.join(__dirname, 'data'), { recursive: true });
}
if (!fs.existsSync(IMAGES_DIR)) {
  fs.mkdirSync(IMAGES_DIR, { recursive: true });
}

// Socket.IO configuration
const io = new Server(server, {
  cors: {
    origin: [
      'http://localhost:3000',
      'https://crashshop.duckdns.org',
      'http://crashshop.duckdns.org'
    ],
    methods: ['GET', 'POST']
  }
});

// Database initialization
const db = new sqlite3.Database(DB_FILE, (err) => {
  if (err) {
    console.error('Error opening database:', err);
  } else {
    console.log('Connected to SQLite database');
    db.run("PRAGMA journal_mode = WAL");
    
    db.serialize(() => {
      db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT
      )`);

      db.run(`CREATE TABLE IF NOT EXISTS profiles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT UNIQUE,
        owner INTEGER,
        equipment TEXT DEFAULT '{}'
      )`);

      db.run(`CREATE TABLE IF NOT EXISTS images (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT,
        originalname TEXT
      )`);

      const defaultProfiles = ['Crash', 'Xellan', 'Kimoth', 'Asya'];
      defaultProfiles.forEach(name => {
        db.run('INSERT OR IGNORE INTO profiles (name, owner, equipment) VALUES (?, ?, ?)', 
          [name, 0, '{}']);
      });
    });
  }
});

// Middleware (DOIT ÊTRE AVANT LES ROUTES)
app.use(cors({
  origin: [
    'http://localhost:3000',
    'https://crashshop.duckdns.org',
    'http://crashshop.duckdns.org'
  ],
  credentials: true
}));
app.use(express.json());
app.use('/images', express.static(IMAGES_DIR));
app.use(express.static(path.join(__dirname, 'public')));

// Multer configuration
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, IMAGES_DIR),
  filename: (req, file, cb) => {
    const name = Date.now() + '-' + file.originalname.replace(/\s+/g, '-');
    cb(null, name);
  }
});
const upload = multer({ storage });

// Helper functions
function signToken(user) {
  return jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
}

function authMiddleware(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ error: 'No auth header' });
  const token = header.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Bad token' });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (e) {
    return res.status(403).json({ error: 'Invalid token' });
  }
}

// ===========================================
// ROUTES AUTH
// ===========================================

app.post('/api/register', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Missing fields' });
  
  const hashed = bcrypt.hashSync(password, 10);
  
  db.run('INSERT INTO users (username, password) VALUES (?, ?)', [username, hashed], function(err) {
    if (err) {
      if (err.message.includes('UNIQUE constraint failed')) {
        return res.status(409).json({ error: 'Username already exists' });
      }
      console.error(err);
      return res.status(500).json({ error: 'Server error' });
    }
    
    const user = { id: this.lastID, username };
    const token = signToken(user);
    res.json({ token, user });
  });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  
  db.get('SELECT * FROM users WHERE username = ?', [username], (err, row) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ error: 'Server error' });
    }
    
    if (!row) return res.status(401).json({ error: 'Invalid credentials' });
    
    const ok = bcrypt.compareSync(password, row.password);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials' });
    
    const token = signToken({ id: row.id, username: row.username });
    res.json({ token, user: { id: row.id, username: row.username } });
  });
});

// ===========================================
// ROUTES PROFILES
// ===========================================

app.get('/api/profiles', (req, res) => {
  db.all('SELECT id, name, owner FROM profiles ORDER BY name', [], (err, rows) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ error: 'Server error' });
    }
    res.json(rows);
  });
});

app.post('/api/profiles', authMiddleware, (req, res) => {
  const { name } = req.body;
  if (!name) return res.status(400).json({ error: 'Missing name' });
  
  db.run('INSERT INTO profiles (name, owner, equipment) VALUES (?, ?, ?)', [name, req.user.id, '{}'], function(err) {
    if (err) {
      if (err.message.includes('UNIQUE constraint failed')) {
        return res.status(409).json({ error: 'Profile already exists' });
      }
      console.error(err);
      return res.status(500).json({ error: 'Server error' });
    }
    
    res.json({ id: this.lastID, name, owner: req.user.id, equipment: {} });
  });
});

app.get('/api/profiles/:name', (req, res) => {
  const name = req.params.name;
  
  db.get('SELECT id, name, owner, equipment FROM profiles WHERE name = ?', [name], (err, row) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ error: 'Server error' });
    }
    
    if (!row) return res.status(404).json({ error: 'Not found' });
    
    try {
      const equipment = JSON.parse(row.equipment || '{}');
      res.json({ id: row.id, name: row.name, owner: row.owner, equipment });
    } catch (e) {
      res.status(500).json({ error: 'Bad data' });
    }
  });
});

app.post('/api/profiles/:name/equipment', authMiddleware, (req, res) => {
  const name = req.params.name;
  const { equipmentId, action } = req.body;
  
  if (!equipmentId || !['add', 'remove'].includes(action)) {
    return res.status(400).json({ error: 'Invalid payload' });
  }
  
  db.get('SELECT id, equipment FROM profiles WHERE name = ?', [name], (err, row) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ error: 'Server error' });
    }
    
    if (!row) return res.status(404).json({ error: 'Profile not found' });

    let equipment = [];
    try { equipment = JSON.parse(row.equipment || '[]'); } catch (e) { equipment = []; }

    if (action === 'add') {
      if (!equipment.includes(equipmentId)) equipment.push(equipmentId);
    } else {
      equipment = equipment.filter(x => x !== equipmentId);
    }

    db.run('UPDATE profiles SET equipment = ? WHERE id = ?', [JSON.stringify(equipment), row.id], function(updateErr) {
      if (updateErr) {
        console.error(updateErr);
        return res.status(500).json({ error: 'Update failed' });
      }

      io.to(name).emit('profileUpdated', { profile: name, equipment });
      res.json({ profile: name, equipment });
    });
  });
});

// ===========================================
// ROUTES SHOP TITANS
// ===========================================

app.get('/api/shop-titans/data/:profileName', (req, res) => {
  const profileName = req.params.profileName;
  
  db.get('SELECT equipment FROM profiles WHERE name = ?', [profileName], (err, row) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ error: 'Server error' });
    }
    
    if (!row) {
      db.run('INSERT INTO profiles (name, owner, equipment) VALUES (?, ?, ?)', [profileName, 0, '{}'], function(insertErr) {
        if (insertErr) {
          console.error(insertErr);
          return res.status(500).json({ error: 'Profile creation failed' });
        }
        res.json({});
      });
    } else {
      try {
        const data = JSON.parse(row.equipment || '{}');
        res.json(data);
      } catch (e) {
        res.json({});
      }
    }
  });
});

app.post('/api/shop-titans/data/:profileName', (req, res) => {
  const profileName = req.params.profileName;
  const data = req.body;
  
  db.run('UPDATE profiles SET equipment = ? WHERE name = ?', [JSON.stringify(data), profileName], function(err) {
    if (err) {
      console.error(err);
      return res.status(500).json({ error: 'Save failed' });
    }
    
    if (this.changes === 0) {
      db.run('INSERT INTO profiles (name, owner, equipment) VALUES (?, ?, ?)', [profileName, 0, JSON.stringify(data)], function(insertErr) {
        if (insertErr) {
          console.error(insertErr);
          return res.status(500).json({ error: 'Profile creation failed' });
        }
        
        io.emit('shopTitansUpdated', { profileName, data });
        res.json({ success: true });
      });
    } else {
      io.emit('shopTitansUpdated', { profileName, data });
      res.json({ success: true });
    }
  });
});

app.get('/api/shop-titans/all-data', (req, res) => {
  db.all('SELECT name, equipment FROM profiles WHERE name IN (?, ?, ?, ?)', 
    ['Crash', 'Xellan', 'Kimoth', 'Asya'], (err, rows) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ error: 'Server error' });
    }
    
    const allData = {};
    rows.forEach(row => {
      try {
        allData[row.name] = JSON.parse(row.equipment || '{}');
      } catch (e) {
        allData[row.name] = {};
      }
    });
    
    res.json(allData);
  });
});

// ===========================================
// ROUTES ADMIN - PROFILS
// ===========================================

app.get('/api/admin/profiles', (req, res) => {
  try {
    const mainJsPath = path.join(__dirname, 'public', 'js', 'main.js');
    
    fs.readFile(mainJsPath, 'utf8', (err, content) => {
      if (err) {
        console.error('Erreur lecture main.js:', err);
        return res.status(500).json({ 
          success: false, 
          message: 'Impossible de lire main.js' 
        });
      }
      
      const regex = /const profileNames = \{([^}]+)\}/s;
      const match = content.match(regex);
      
      if (!match) {
        return res.status(500).json({ 
          success: false, 
          message: 'Impossible de trouver profileNames' 
        });
      }
      
      const profilesContent = match[1];
      const profiles = {};
      
      const lines = profilesContent.split('\n');
      lines.forEach(line => {
        const profileMatch = line.match(/(\d+):\s*'([^']+)'/);
        if (profileMatch) {
          profiles[profileMatch[1]] = profileMatch[2];
        }
      });
      
      res.json({ success: true, profiles });
    });
    
  } catch (error) {
    console.error('Erreur:', error);
    res.status(500).json({ 
      success: false, 
      message: error.message 
    });
  }
});

app.post('/api/admin/add-profile', (req, res) => {
  console.log('Headers:', req.headers);
  console.log('Body:', req.body);
  
  try {
    const { profileNumber, profileName } = req.body;
    
    if (!profileNumber || !profileName) {
      console.log('Données manquantes:', { profileNumber, profileName });
      return res.status(400).json({ 
        success: false, 
        message: 'Numéro de profil et nom requis',
        received: req.body
      });
    }
    
    console.log(`Modification du profil ${profileNumber}: ${profileName}`);
    
    const mainJsPath = path.join(__dirname, 'public', 'js', 'main.js');
    
    fs.readFile(mainJsPath, 'utf8', (err, content) => {
      if (err) {
        console.error('Erreur lecture main.js:', err);
        return res.status(500).json({ 
          success: false, 
          message: 'Impossible de lire main.js' 
        });
      }
      
      const regex = /const profileNames = \{([^}]+)\}/s;
      const match = content.match(regex);
      
      if (!match) {
        return res.status(500).json({ 
          success: false, 
          message: 'Impossible de trouver profileNames dans main.js' 
        });
      }
      
      let profilesContent = match[1];
      const profileRegex = new RegExp(`\\s*${profileNumber}:\\s*'[^']*'`, 'g');
      
      if (profileRegex.test(profilesContent)) {
        profilesContent = profilesContent.replace(
          profileRegex,
          `\n    ${profileNumber}: '${profileName}'`
        );
        console.log(`Profil ${profileNumber} modifié`);
      } else {
        profilesContent = profilesContent.trim();
        if (!profilesContent.endsWith(',')) {
          profilesContent += ',';
        }
        profilesContent += `\n    ${profileNumber}: '${profileName}'`;
        console.log(`Profil ${profileNumber} ajouté`);
      }
      
      const newProfileNames = `const profileNames = {${profilesContent}\n}`;
      const newContent = content.replace(regex, newProfileNames);
      
      fs.writeFile(mainJsPath, newContent, 'utf8', (writeErr) => {
        if (writeErr) {
          console.error('Erreur écriture main.js:', writeErr);
          return res.status(500).json({ 
            success: false, 
            message: 'Impossible de sauvegarder main.js' 
          });
        }
        
        console.log(`Profil ${profileNumber} (${profileName}) sauvegardé avec succès`);
        
        db.run('INSERT OR IGNORE INTO profiles (name, owner, equipment) VALUES (?, ?, ?)', 
          [profileName, 0, '{}'], (dbErr) => {
            if (dbErr) {
              console.log('Note: Profil déjà existant dans la DB');
            }
          }
        );
        
        res.json({ 
          success: true, 
          message: `Profil ${profileNumber} (${profileName}) enregistré avec succès` 
        });
      });
    });
    
  } catch (error) {
    console.error('Erreur:', error);
    res.status(500).json({ 
      success: false, 
      message: error.message 
    });
  }
});

// ===========================================
// ROUTES ADMIN - ARMES
// ===========================================

app.post('/api/admin/add-weapon', (req, res) => {
  const { category, weapon } = req.body;
  
  if (!category || !weapon) {
    return res.status(400).json({ error: 'Missing data' });
  }
  
  const filePath = path.join(__dirname, 'public', 'data', 'armes.js');
  
  fs.readFile(filePath, 'utf8', (err, data) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ error: 'Failed to read file' });
    }
    
    try {
      const categoryRegex = new RegExp(`('${category}':\\s*\\[)([\\s\\S]*?)(\\](?:,|\\s*}))`, 'g');
      const match = categoryRegex.exec(data);
      
      if (!match) {
        return res.status(404).json({ error: 'Category not found' });
      }
      
      const weaponText = `{
            id: ${weapon.id},
            nom: "${weapon.nom}",
            description: "${weapon.description}",
            tier: "${weapon.tier}",
            rarity: "${weapon.rarity}",
            icon: "${weapon.icon}",
            completed: false
        }`;
      
      const itemsSection = match[2];
      
      // Extraire toutes les armes existantes
      const itemRegex = /\{[\s\S]*?id:\s*(\d+),[\s\S]*?tier:\s*"(Tier \d+)"[\s\S]*?\}/g;
      const existingItems = [];
      let itemMatch;
      
      while ((itemMatch = itemRegex.exec(itemsSection)) !== null) {
        existingItems.push({
          text: itemMatch[0],
          tier: parseInt(itemMatch[2].replace('Tier ', ''))
        });
      }
      
      // Ajouter la nouvelle arme
      const newWeaponTier = parseInt(weapon.tier.replace('Tier ', ''));
      existingItems.push({
        text: weaponText,
        tier: newWeaponTier
      });
      
      // Trier par tier
      existingItems.sort((a, b) => a.tier - b.tier);
      
      // Reconstruire la section avec les virgules
      let newItemsSection = '';
      existingItems.forEach((item, index) => {
        if (index > 0) newItemsSection += ',';
        newItemsSection += '\n        ' + item.text;
      });
      
      const newData = data.replace(
        categoryRegex,
        `$1${newItemsSection}\n    $3`
      );
      
      fs.writeFile(filePath, newData, 'utf8', (writeErr) => {
        if (writeErr) {
          console.error(writeErr);
          return res.status(500).json({ error: 'Failed to write file' });
        }
        
        res.json({ success: true, weapon });
      });
      
    } catch (parseErr) {
      console.error(parseErr);
      res.status(500).json({ error: 'Failed to parse file' });
    }
  });
});

// ===========================================
// ROUTE POUR LES ITEMS RÉCENTS (pour l'admin)
// ===========================================

app.get('/api/admin/recent-weapons', (req, res) => {
  const armesPath = path.join(__dirname, 'public', 'data', 'armes.js');
  
  fs.readFile(armesPath, 'utf8', (err, data) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ error: 'Failed to read file' });
    }
    
    try {
      const weapons = [];
      const categories = ['Épées', 'Haches', 'Dagues', 'Masses', 'Lances', 'Arcs', 'Baguettes', 'Bâtons', 'Pistolets', 'Arbalettes', 'Instruments', 'Doubles Lames'];
      
      categories.forEach(category => {
        const categoryRegex = new RegExp(`'${category}':\\s*\\[([\\s\\S]*?)\\](?:,|\\s*})`, 'g');
        const match = categoryRegex.exec(data);
        
        if (match) {
          const itemsText = match[1];
          const itemRegex = /\{[\s\S]*?id:\s*(\d+),[\s\S]*?nom:\s*"([^"]*)",[\s\S]*?description:\s*"([^"]*)",[\s\S]*?tier:\s*"([^"]*)",[\s\S]*?rarity:\s*"([^"]*)",[\s\S]*?icon:\s*"([^"]*)"[\s\S]*?\}/g;
          
          let itemMatch;
          while ((itemMatch = itemRegex.exec(itemsText)) !== null) {
            weapons.push({
              id: parseInt(itemMatch[1]),
              nom: itemMatch[2],
              description: itemMatch[3],
              tier: itemMatch[4],
              rarity: itemMatch[5],
              icon: itemMatch[6],
              category: category
            });
          }
        }
      });
      
      // Trier par ID décroissant et prendre les 10 premiers
      weapons.sort((a, b) => b.id - a.id);
      const recentWeapons = weapons.slice(0, 10);
      
      res.json(recentWeapons);
      
    } catch (parseErr) {
      console.error(parseErr);
      res.status(500).json({ error: 'Failed to parse file' });
    }
  });
});



// Pour les armures
app.post('/api/admin/add-armor', (req, res) => {
  const { category, armor } = req.body;
  
  if (!category || !armor) {
    return res.status(400).json({ error: 'Missing data' });
  }
  
  const filePath = path.join(__dirname, 'public', 'data', 'armures.js');
  
  fs.readFile(filePath, 'utf8', (err, data) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ error: 'Failed to read file' });
    }
    
    try {
      const categoryRegex = new RegExp(`('${category}':\\s*\\[)([\\s\\S]*?)(\\](?:,|\\s*}))`, 'g');
      const match = categoryRegex.exec(data);
      
      if (!match) {
        return res.status(404).json({ error: 'Category not found' });
      }
      
      const armorText = `{
            id: ${armor.id},
            nom: "${armor.nom}",
            description: "${armor.description}",
            tier: "${armor.tier}",
            rarity: "${armor.rarity}",
            icon: "${armor.icon}",
            completed: false
        }`;
      
      const itemsSection = match[2];
      
      // Extraire toutes les armures existantes
      const itemRegex = /\{[\s\S]*?id:\s*(\d+),[\s\S]*?tier:\s*"(Tier \d+)"[\s\S]*?\}/g;
      const existingItems = [];
      let itemMatch;
      
      while ((itemMatch = itemRegex.exec(itemsSection)) !== null) {
        existingItems.push({
          text: itemMatch[0],
          tier: parseInt(itemMatch[2].replace('Tier ', ''))
        });
      }
      
      // Ajouter la nouvelle armure
      const newArmorTier = parseInt(armor.tier.replace('Tier ', ''));
      existingItems.push({
        text: armorText,
        tier: newArmorTier
      });
      
      // Trier par tier
      existingItems.sort((a, b) => a.tier - b.tier);
      
      // Reconstruire la section
      let newItemsSection = '';
      existingItems.forEach((item, index) => {
        if (index > 0) newItemsSection += ',';
        newItemsSection += '\n        ' + item.text;
      });
      
      const newData = data.replace(
        categoryRegex,
        `$1${newItemsSection}\n    $3`
      );
      
      fs.writeFile(filePath, newData, 'utf8', (writeErr) => {
        if (writeErr) {
          console.error(writeErr);
          return res.status(500).json({ error: 'Failed to write file' });
        }
        
        res.json({ success: true, armor });
      });
      
    } catch (parseErr) {
      console.error(parseErr);
      res.status(500).json({ error: 'Failed to parse file' });
    }
  });
});

// ===========================================
// ROUTES ADMIN - ACCESSOIRES
// ===========================================

app.post('/api/admin/add-accessory', (req, res) => {
  const { category, accessory } = req.body;
  
  if (!category || !accessory) {
    return res.status(400).json({ error: 'Missing data' });
  }
  
  const filePath = path.join(__dirname, 'public', 'data', 'accessoires.js');
  
  fs.readFile(filePath, 'utf8', (err, data) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ error: 'Failed to read file' });
    }
    
    try {
      const categoryRegex = new RegExp(`('${category}':\\s*\\[)([\\s\\S]*?)(\\](?:,|\\s*}))`, 'g');
      const match = categoryRegex.exec(data);
      
      if (!match) {
        return res.status(404).json({ error: 'Category not found' });
      }
      
      const accessoryText = `{
            id: ${accessory.id},
            nom: "${accessory.nom}",
            description: "${accessory.description}",
            tier: "${accessory.tier}",
            rarity: "${accessory.rarity}",
            icon: "${accessory.icon}",
            completed: false
        }`;
      
      const itemsSection = match[2];
      
      // Extraire tous les accessoires existants
      const itemRegex = /\{[\s\S]*?id:\s*(\d+),[\s\S]*?tier:\s*"(Tier \d+)"[\s\S]*?\}/g;
      const existingItems = [];
      let itemMatch;
      
      while ((itemMatch = itemRegex.exec(itemsSection)) !== null) {
        existingItems.push({
          text: itemMatch[0],
          tier: parseInt(itemMatch[2].replace('Tier ', ''))
        });
      }
      
      // Ajouter le nouvel accessoire
      const newAccessoryTier = parseInt(accessory.tier.replace('Tier ', ''));
      existingItems.push({
        text: accessoryText,
        tier: newAccessoryTier
      });
      
      // Trier par tier
      existingItems.sort((a, b) => a.tier - b.tier);
      
      // Reconstruire la section
      let newItemsSection = '';
      existingItems.forEach((item, index) => {
        if (index > 0) newItemsSection += ',';
        newItemsSection += '\n        ' + item.text;
      });
      
      const newData = data.replace(
        categoryRegex,
        `$1${newItemsSection}\n    $3`
      );
      
      fs.writeFile(filePath, newData, 'utf8', (writeErr) => {
        if (writeErr) {
          console.error(writeErr);
          return res.status(500).json({ error: 'Failed to write file' });
        }
        
        res.json({ success: true, accessory });
      });
      
    } catch (parseErr) {
      console.error(parseErr);
      res.status(500).json({ error: 'Failed to parse file' });
    }
  });
});

// ===========================================
// ROUTES ADMIN - PIERRES
// ===========================================

app.post('/api/admin/add-stone', (req, res) => {
  const { category, stone } = req.body;
  
  if (!category || !stone) {
    return res.status(400).json({ error: 'Missing data' });
  }
  
  const filePath = path.join(__dirname, 'public', 'data', 'pierres.js');
  
  fs.readFile(filePath, 'utf8', (err, data) => {
    if (err) {
      console.error(err);
      return res.status(500).json({ error: 'Failed to read file' });
    }
    
    try {
      const categoryRegex = new RegExp(`('${category}':\\s*\\[)([\\s\\S]*?)(\\](?:,|\\s*}))`, 'g');
      const match = categoryRegex.exec(data);
      
      if (!match) {
        return res.status(404).json({ error: 'Category not found' });
      }
      
      const stoneText = `{
            id: ${stone.id},
            nom: "${stone.nom}",
            description: "${stone.description}",
            tier: "${stone.tier}",
            rarity: "${stone.rarity}",
            icon: "${stone.icon}",
            completed: false
        }`;
      
      const itemsSection = match[2];
      
      // Extraire toutes les pierres existantes
      const itemRegex = /\{[\s\S]*?id:\s*(\d+),[\s\S]*?tier:\s*"(Tier \d+)"[\s\S]*?\}/g;
      const existingItems = [];
      let itemMatch;
      
      while ((itemMatch = itemRegex.exec(itemsSection)) !== null) {
        existingItems.push({
          text: itemMatch[0],
          tier: parseInt(itemMatch[2].replace('Tier ', ''))
        });
      }
      
      // Ajouter la nouvelle pierre
      const newStoneTier = parseInt(stone.tier.replace('Tier ', ''));
      existingItems.push({
        text: stoneText,
        tier: newStoneTier
      });
      
      // Trier par tier
      existingItems.sort((a, b) => a.tier - b.tri);
      
      // Reconstruire la section
      let newItemsSection = '';
      existingItems.forEach((item, index) => {
        if (index > 0) newItemsSection += ',';
        newItemsSection += '\n        ' + item.text;
      });
      
      const newData = data.replace(
        categoryRegex,
        `$1${newItemsSection}\n    $3`
      );
      
      fs.writeFile(filePath, newData, 'utf8', (writeErr) => {
        if (writeErr) {
          console.error(writeErr);
          return res.status(500).json({ error: 'Failed to write file' });
        }
        
        res.json({ success: true, stone });
      });
      
    } catch (parseErr) {
      console.error(parseErr);
      res.status(500).json({ error: 'Failed to parse file' });
    }
  });
});



// ===========================================
// ROUTES UPLOADS
// ===========================================

app.post('/api/upload', upload.single('image'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file' });
  
  db.run('INSERT INTO images (filename, originalname) VALUES (?, ?)', [req.file.filename, req.file.originalname], function(err) {
    if (err) {
      console.error(err);
      return res.status(500).json({ error: 'Database error' });
    }
    
    const url = `/images/${req.file.filename}`;
    res.json({ url, id: this.lastID });
  });
});

// ===========================================
// SOCKET.IO
// ===========================================

io.on('connection', (socket) => {
  console.log('User connected:', socket.id);
  
  socket.on('joinProfile', (profileName) => {
    socket.join(profileName);
    console.log(`User ${socket.id} joined profile: ${profileName}`);
  });
  
  socket.on('leaveProfile', (profileName) => {
    socket.leave(profileName);
    console.log(`User ${socket.id} left profile: ${profileName}`);
  });
  
  socket.on('disconnect', () => {
    console.log('User disconnected:', socket.id);
  });
});

// ===========================================
// START SERVER
// ===========================================

server.listen(PORT, () => {
  console.log(`Server listening on port ${PORT}`);
  console.log(`Database file: ${DB_FILE}`);
  console.log(`Images directory: ${IMAGES_DIR}`);
});