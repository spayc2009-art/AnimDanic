require("dotenv").config();
const express=require("express");
const session=require("express-session");
const helmet=require("helmet");
const bcrypt=require("bcryptjs");
const Database=require("better-sqlite3");
const path=require("path");
const fs=require("fs");
const multer=require("multer");
const app=express();
const db=new Database(process.env.DB_PATH||"animdanic.sqlite");
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT NOT NULL, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS anime(id INTEGER PRIMARY KEY, title TEXT NOT NULL, description TEXT DEFAULT '', poster TEXT DEFAULT '', category TEXT DEFAULT 'Приключения', year INTEGER DEFAULT 2026, status TEXT DEFAULT 'Онгоинг', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS seasons(id INTEGER PRIMARY KEY, anime_id INTEGER NOT NULL REFERENCES anime(id) ON DELETE CASCADE, season_number INTEGER NOT NULL, title TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS episodes(id INTEGER PRIMARY KEY, season_id INTEGER NOT NULL REFERENCES seasons(id) ON DELETE CASCADE, episode_number INTEGER NOT NULL, title TEXT NOT NULL, video_url TEXT NOT NULL, duration TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS favorites(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, anime_id INTEGER NOT NULL REFERENCES anime(id) ON DELETE CASCADE, PRIMARY KEY(user_id,anime_id));
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '');

`);
const count=db.prepare("SELECT COUNT(*) n FROM anime").get().n;
if(!count){
 const add=db.prepare("INSERT INTO anime(title,description,poster,category,year,status) VALUES(?,?,?,?,?,?)");
 const samples=[
 ["Лунный странник","Авторская история о путешествии по летающим островам.","","Фэнтези",2026,"Онгоинг"],
 ["Город после звёзд","Независимая фантастическая история о городе будущего.","","Фантастика",2026,"Завершён"],
 ["Команда ветра","Приключения друзей в неизвестных землях.","","Приключения",2026,"Онгоинг"],
 ["Кафе на краю мира","Комедийные истории необычного кафе.","","Комедия",2026,"Онгоинг"]
 ];
 for(const x of samples){const id=add.run(...x).lastInsertRowid;const sid=db.prepare("INSERT INTO seasons(anime_id,season_number,title) VALUES(?,?,?)").run(id,1,"Первый сезон").lastInsertRowid;
 db.prepare("INSERT INTO episodes(season_id,episode_number,title,video_url) VALUES(?,?,?,?)").run(sid,1,"Пилотная серия","");}
}
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:"1mb"}));
app.use(session({secret:process.env.SESSION_SECRET||"CHANGE_THIS_SECRET_BEFORE_DEPLOY",resave:false,saveUninitialized:false,cookie:{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",maxAge:7*24*60*60*1000}}));
app.use(express.static(path.join(__dirname,"public")));
const uploadDir=path.join(__dirname,"public","uploads");
fs.mkdirSync(uploadDir,{recursive:true});
const storage=multer.diskStorage({destination:(req,file,cb)=>cb(null,uploadDir),filename:(req,file,cb)=>cb(null,Date.now()+"-"+Math.random().toString(36).slice(2,10)+path.extname(file.originalname).toLowerCase())});
const posterUpload=multer({storage,limits:{fileSize:5*1024*1024},fileFilter:(req,file,cb)=>cb(null,["image/jpeg","image/png","image/webp","image/gif"].includes(file.mimetype))});
const safeUser=u=>u?({id:u.id,username:u.username,email:u.email}):null;
const current=req=>req.session.userId?db.prepare("SELECT id,username,email FROM users WHERE id=?").get(req.session.userId):null;
function auth(req,res,next){if(!current(req))return res.status(401).json({error:"Сначала войдите в аккаунт."});next();}
function admin(req,res,next){const u=current(req);if(!u||u.email!==process.env.ADMIN_EMAIL)return res.status(403).json({error:"Доступ только для администратора."});next();}
app.get("/api/config",(req,res)=>{const get=k=>db.prepare("SELECT value FROM settings WHERE key=?").get(k)?.value||"";res.json({adTop:get("adTop"),adBottom:get("adBottom")});});
app.get("/api/me",(req,res)=>res.json({user:safeUser(current(req))}));
app.post("/api/register",async(req,res)=>{const {username,email,password}=req.body||{};if(!username||!email||!password||password.length<8)return res.status(400).json({error:"Укажите имя, email и пароль не короче 8 символов."});try{const hash=await bcrypt.hash(password,12);const id=db.prepare("INSERT INTO users(username,email,password_hash) VALUES(?,?,?)").run(username.trim().slice(0,40),email.trim().toLowerCase(),hash).lastInsertRowid;req.session.userId=id;res.json({user:safeUser(current(req))});}catch(e){res.status(409).json({error:"Этот email уже зарегистрирован."});}});
app.post("/api/login",async(req,res)=>{const {email,password}=req.body||{};const u=db.prepare("SELECT * FROM users WHERE email=?").get((email||"").trim().toLowerCase());if(!u||!await bcrypt.compare(password||"",u.password_hash))return res.status(401).json({error:"Неверный email или пароль."});req.session.userId=u.id;res.json({user:safeUser(u)});});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/anime",(req,res)=>{const {q="",category=""}=req.query;let rows=db.prepare("SELECT * FROM anime WHERE title LIKE ? AND (?='' OR category=?) ORDER BY id DESC").all("%"+q+"%",category,category);const uid=current(req)?.id;const fav=uid?new Set(db.prepare("SELECT anime_id FROM favorites WHERE user_id=?").all(uid).map(x=>x.anime_id)):new Set();res.json(rows.map(a=>({...a,favorite:fav.has(a.id)})));});
app.get("/api/categories",(req,res)=>res.json(db.prepare("SELECT DISTINCT category FROM anime ORDER BY category").all().map(x=>x.category)));
app.get("/api/anime/:id",(req,res)=>{const a=db.prepare("SELECT * FROM anime WHERE id=?").get(req.params.id);if(!a)return res.status(404).json({error:"Не найдено"});const seasons=db.prepare("SELECT * FROM seasons WHERE anime_id=? ORDER BY season_number").all(a.id).map(s=>({...s,episodes:db.prepare("SELECT * FROM episodes WHERE season_id=? ORDER BY episode_number").all(s.id)}));res.json({...a,seasons});});
app.get("/api/favorites",auth,(req,res)=>res.json(db.prepare("SELECT a.* FROM anime a JOIN favorites f ON f.anime_id=a.id WHERE f.user_id=? ORDER BY a.title").all(req.session.userId)));
app.post("/api/favorites/:id",auth,(req,res)=>{const id=Number(req.params.id);const exists=db.prepare("SELECT 1 FROM favorites WHERE user_id=? AND anime_id=?").get(req.session.userId,id);if(exists)db.prepare("DELETE FROM favorites WHERE user_id=? AND anime_id=?").run(req.session.userId,id);else db.prepare("INSERT OR IGNORE INTO favorites(user_id,anime_id) VALUES(?,?)").run(req.session.userId,id);res.json({favorite:!exists});});
// Admin endpoints: admin email is configured in .env. Use HTTPS in production.
app.post("/api/admin/anime",admin,(req,res)=>{const {title,description="",poster="",category="Приключения",year=2026,status="Онгоинг"}=req.body||{};if(!title)return res.status(400).json({error:"Нужно название"});const id=db.prepare("INSERT INTO anime(title,description,poster,category,year,status) VALUES(?,?,?,?,?,?)").run(title,description,poster,category,year,status).lastInsertRowid;res.json({id});});
app.post("/api/admin/anime/:id/seasons",admin,(req,res)=>{const {season_number=1,title=""}=req.body||{};const id=db.prepare("INSERT INTO seasons(anime_id,season_number,title) VALUES(?,?,?)").run(req.params.id,season_number,title).lastInsertRowid;res.json({id});});
app.post("/api/admin/seasons/:id/episodes",admin,(req,res)=>{const {episode_number=1,title,video_url,duration=""}=req.body||{};if(!title||!video_url)return res.status(400).json({error:"Нужны название серии и URL видео"});const id=db.prepare("INSERT INTO episodes(season_id,episode_number,title,video_url,duration) VALUES(?,?,?,?,?)").run(req.params.id,episode_number,title,video_url,duration).lastInsertRowid;res.json({id});});

// Admin dashboard data and management APIs
app.get("/api/admin/check",admin,(req,res)=>res.json({ok:true,user:safeUser(current(req))}));
app.get("/api/admin/stats",admin,(req,res)=>res.json({
 users:db.prepare("SELECT COUNT(*) n FROM users").get().n,
 anime:db.prepare("SELECT COUNT(*) n FROM anime").get().n,
 seasons:db.prepare("SELECT COUNT(*) n FROM seasons").get().n,
 episodes:db.prepare("SELECT COUNT(*) n FROM episodes").get().n
}));
app.get("/api/admin/users",admin,(req,res)=>res.json(db.prepare("SELECT id,username,email,created_at FROM users ORDER BY id DESC").all()));
app.delete("/api/admin/users/:id",admin,(req,res)=>{if(Number(req.params.id)===current(req).id)return res.status(400).json({error:"Нельзя удалить собственный аккаунт администратора."});db.prepare("DELETE FROM users WHERE id=?").run(req.params.id);res.json({ok:true});});
app.get("/api/admin/anime",admin,(req,res)=>res.json(db.prepare("SELECT * FROM anime ORDER BY id DESC").all()));
app.delete("/api/admin/anime/:id",admin,(req,res)=>{db.prepare("DELETE FROM anime WHERE id=?").run(req.params.id);res.json({ok:true});});
app.post("/api/admin/upload-poster",admin,posterUpload.single("poster"),(req,res)=>{if(!req.file)return res.status(400).json({error:"Выберите изображение JPG, PNG, WEBP или GIF до 5 МБ."});res.json({url:"/uploads/"+req.file.filename});});
app.get("/api/admin/ads",admin,(req,res)=>{const get=k=>db.prepare("SELECT value FROM settings WHERE key=?").get(k)?.value||"";res.json({adTop:get("adTop"),adBottom:get("adBottom")});});
app.put("/api/admin/ads",admin,(req,res)=>{const {adTop="",adBottom=""}=req.body||{};if(adTop.length>20000||adBottom.length>20000)return res.status(400).json({error:"Код рекламного блока слишком длинный (лимит 20 000 символов)."});const put=db.prepare("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value");put.run("adTop",adTop);put.run("adBottom",adBottom);res.json({ok:true});});
const port=process.env.PORT||3000;app.use((err,req,res,next)=>{if(err instanceof multer.MulterError)return res.status(400).json({error:"Ошибка загрузки файла: "+err.message});if(err)return res.status(400).json({error:err.message||"Ошибка сервера"});next();});
app.listen(port,()=>console.log(`AnimDanic запущен: http://localhost:${port}`));
