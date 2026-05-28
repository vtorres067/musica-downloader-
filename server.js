const express = require("express");
const session = require("express-session");
const multer = require("multer");
const archiver = require("archiver");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const UPLOADS_DIR = path.join(__dirname, "uploads");
const PASSWORD_FILE = path.join(__dirname, ".password.json");

function initPassword() {
  if (!fs.existsSync(PASSWORD_FILE)) {
    const salt = crypto.randomBytes(16).toString("hex");
    const hash = crypto.scryptSync("admin", salt, 64).toString("hex");
    fs.writeFileSync(PASSWORD_FILE, JSON.stringify({ salt, hash }));
  }
}
initPassword();

function verifyPassword(password) {
  const { salt, hash } = JSON.parse(fs.readFileSync(PASSWORD_FILE, "utf-8"));
  const derivedHash = crypto.scryptSync(password, salt, 64).toString("hex");
  return hash === derivedHash;
}

function setPassword(newPassword) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(newPassword, salt, 64).toString("hex");
  fs.writeFileSync(PASSWORD_FILE, JSON.stringify({ salt, hash }));
}

app.use(express.static("public"));
app.use("/admin", express.static("admin"));
app.use("/uploads", express.static(UPLOADS_DIR));
app.use(express.json());

app.use(
  session({
    secret: crypto.randomBytes(32).toString("hex"),
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: "strict", maxAge: 24 * 60 * 60 * 1000 },
  })
);

function requireAuth(req, res, next) {
  if (req.session.authenticated) return next();
  if (req.path.startsWith("/api/admin")) {
    return res.status(401).json({ error: "No autenticado" });
  }
  if (req.method === "GET" && !req.path.startsWith("/api/")) {
    return res.redirect("/admin/login.html");
  }
  next();
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const album = req.body.album || "Sin Album";
    const dir = path.join(UPLOADS_DIR, album);
    fs.mkdirSync(dir, { recursive: true });
    cb(null, dir);
  },
  filename: (req, file, cb) => {
    cb(null, file.originalname);
  },
});

const upload = multer({
  storage,
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if ([".mp3", ".wav", ".flac", ".ogg", ".m4a", ".aac", ".wma"].includes(ext)) {
      cb(null, true);
    } else {
      cb(new Error("Solo se permiten archivos de audio"));
    }
  },
});

function getAlbums() {
  if (!fs.existsSync(UPLOADS_DIR)) return [];
  return fs.readdirSync(UPLOADS_DIR).filter((f) =>
    fs.statSync(path.join(UPLOADS_DIR, f)).isDirectory()
  );
}

function getSongs(album) {
  const dir = path.join(UPLOADS_DIR, album);
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter((f) =>
    [".mp3", ".wav", ".flac", ".ogg", ".m4a", ".aac", ".wma"].includes(
      path.extname(f).toLowerCase()
    )
  );
}

app.get("/api/albums", (req, res) => {
  const albums = getAlbums();
  const data = albums.map((album) => ({
    name: album,
    songs: getSongs(album),
  }));
  res.json(data);
});

app.get("/api/download/:album", (req, res) => {
  const album = req.params.album;
  const song = req.query.song;
  const albumPath = path.join(UPLOADS_DIR, album);

  if (!fs.existsSync(albumPath)) {
    return res.status(404).send("Album no encontrado");
  }

  if (song) {
    const filePath = path.join(albumPath, song);
    if (!fs.existsSync(filePath)) {
      return res.status(404).send("Cancion no encontrada");
    }
    res.download(filePath);
  } else {
    res.setHeader("Content-Type", "application/zip");
    res.setHeader("Content-Disposition", `attachment; filename="${album}.zip"`);

    const archive = archiver("zip", { zlib: { level: 5 } });
    archive.pipe(res);
    archive.directory(albumPath, false);
    archive.finalize();
  }
});

app.get("/api/admin/check", (req, res) => {
  res.json({ authenticated: !!req.session.authenticated });
});

app.post("/api/admin/login", (req, res) => {
  const { password } = req.body;
  if (verifyPassword(password)) {
    req.session.authenticated = true;
    return res.json({ success: true });
  }
  res.status(401).json({ error: "Contrasena incorrecta" });
});

app.post("/api/admin/logout", (req, res) => {
  req.session.destroy();
  res.json({ success: true });
});

app.post("/api/admin/change-password", requireAuth, (req, res) => {
  const { currentPassword, newPassword } = req.body;
  if (!verifyPassword(currentPassword)) {
    return res.status(401).json({ error: "Contrasena actual incorrecta" });
  }
  if (!newPassword || newPassword.length < 4) {
    return res.status(400).json({ error: "La nueva contrasena debe tener al menos 4 caracteres" });
  }
  setPassword(newPassword);
  res.json({ success: true });
});

app.post("/api/upload", requireAuth, upload.array("songs", 50), (req, res) => {
  if (!req.files || req.files.length === 0) {
    return res.status(400).send("No se subieron archivos");
  }
  res.send(`Subidos ${req.files.length} archivo(s) correctamente`);
});

app.post("/api/album", requireAuth, (req, res) => {
  const { name } = req.body;
  if (!name) return res.status(400).send("Nombre requerido");
  const dir = path.join(UPLOADS_DIR, name);
  fs.mkdirSync(dir, { recursive: true });
  res.send("Album creado");
});

app.delete("/api/album/:name", requireAuth, (req, res) => {
  const dir = path.join(UPLOADS_DIR, req.params.name);
  if (fs.existsSync(dir)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  res.send("Album eliminado");
});

app.delete("/api/song/:album/:song", requireAuth, (req, res) => {
  const filePath = path.join(UPLOADS_DIR, req.params.album, req.params.song);
  if (fs.existsSync(filePath)) {
    fs.unlinkSync(filePath);
  }
  res.send("Cancion eliminada");
});

app.use((err, req, res, next) => {
  res.status(400).send(err.message || "Error");
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`Servidor corriendo en http://0.0.0.0:${PORT}`);
});
