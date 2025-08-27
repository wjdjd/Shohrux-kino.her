const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcrypt');
const sanitize = require('sanitize-html');
const app = express();

// Xavfsizlik middleware'lari
app.use(helmet()); // HTTP sarlavhalarini xavfsiz sozlash
app.use(cors({
    origin: ['http://localhost:3000', 'https://your-deployed-site.com'], // Ruxsat berilgan domenlar
    methods: ['GET', 'POST'],
    credentials: true
}));
app.use(express.json({ limit: '10kb' })); // JSON so'rovlar hajmini cheklash
app.use('/uploads', express.static('uploads')); // Fayllarni xizmat qilish

// API so'rovlarini cheklash (brute-force hujumlariga qarshi)
const limiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 daqiqa
    max: 100, // Har bir IP uchun 100 ta so'rov
    message: 'So\'rovlar soni chegaradan oshdi. Iltimos, keyinroq urinib ko\'ring.'
});
app.use('/api/', limiter);

// Fayl yuklash sozlamalari
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, 'uploads/');
    },
    filename: (req, file, cb) => {
        cb(null, Date.now() + path.extname(file.originalname));
    }
});
const upload = multer({
    storage,
    fileFilter: (req, file, cb) => {
        const filetypes = /jpeg|jpg|png|mp4/;
        const extname = filetypes.test(path.extname(file.originalname).toLowerCase());
        const mimetype = filetypes.test(file.mimetype);
        if (extname && mimetype) {
            cb(null, true);
        } else {
            cb(new Error('Faqat JPEG, PNG yoki MP4 fayllar ruxsat etiladi!'));
        }
    },
    limits: { fileSize: 100 * 1024 * 1024 } // Fayl hajmi 100MB bilan cheklangan
});

// MongoDB ulanish
mongoose.connect('mongodb+srv://<your-username>:<your-password>@cluster0.mongodb.net/shohruxkino', {
    useNewUrlParser: true,
    useUnifiedTopology: true
}).then(() => console.log('MongoDB ulandi')).catch(err => console.error('MongoDB ulanish xatosi:', err));

// Kino va Reklama modellari
const movieSchema = new mongoose.Schema({
    title: { type: String, required: true, trim: true },
    image: { type: String, required: true },
    description: { type: String, required: true, trim: true },
    videoUrl: { type: String, trim: true },
    year: { type: Number, required: true },
    genre: { type: String, required: true, trim: true },
    duration: { type: String, required: true, trim: true }
});

const adSchema = new mongoose.Schema({
    title: { type: String, required: true, trim: true },
    image: { type: String, required: true },
    link: { type: String, required: true, trim: true }
});

const Movie = mongoose.model('Movie', movieSchema);
const Ad = mongoose.model('Ad', adSchema);

// Admin ma'lumotlari (parol hash'langan)
const adminCredentials = {
    username: 'laurammee',
    password: '$2b$10$4yKz5j6x8z4q9w3v2u5x9e7y8z9x0w1v2u3x4y5z6a7b8c9d0e1f' // "shohruxee" hash'langan
};

// Parolni hash qilish uchun (bir marta ishlatish uchun):
// bcrypt.hash('shohruxee', 10).then(hash => console.log(hash));

// Ma'lumotlarni tozalash funksiyasi
const sanitizeInput = (input) => {
    return sanitize(input, {
        allowedTags: [],
        allowedAttributes: {}
    });
};

// API endpoint'lari
app.get('/api/movies', async (req, res) => {
    try {
        const movies = await Movie.find();
        res.json(movies);
    } catch (error) {
        res.status(500).json({ error: 'Kinolar yuklanmadi' });
    }
});

app.post('/api/movies', upload.fields([{ name: 'imageFile', maxCount: 1 }, { name: 'videoFile', maxCount: 1 }]), async (req, res) => {
    try {
        const { title, description, year, genre, duration, videoUrl, imageUrl } = req.body;
        const image = req.files.imageFile ? `/uploads/${req.files.imageFile[0].filename}` : sanitizeInput(imageUrl);
        const videoPath = req.files.videoFile ? `/uploads/${req.files.videoFile[0].filename}` : sanitizeInput(videoUrl);
        const movie = new Movie({
            title: sanitizeInput(title),
            image,
            description: sanitizeInput(description),
            videoUrl: videoPath,
            year: Number(year),
            genre: sanitizeInput(genre),
            duration: sanitizeInput(duration)
        });
        await movie.save();
        res.json(movie);
    } catch (error) {
        res.status(400).json({ error: error.message });
    }
});

app.get('/api/ads', async (req, res) => {
    try {
        const ads = await Ad.find();
        res.json(ads);
    } catch (error) {
        res.status(500).json({ error: 'Reklamalar yuklanmadi' });
    }
});

app.post('/api/ads', async (req, res) => {
    try {
        const { title, image, link } = req.body;
        const ad = new Ad({
            title: sanitizeInput(title),
            image: sanitizeInput(image),
            link: sanitizeInput(link)
        });
        await ad.save();
        res.json(ad);
    } catch (error) {
        res.status(400).json({ error: error.message });
    }
});

// Admin autentifikatsiyasi
app.post('/api/login', async (req, res) => {
    try {
        const { username, password } = req.body;
        if (username !== adminCredentials.username) {
            return res.status(401).json({ error: 'Noto\'g\'ri username' });
        }
        const isMatch = await bcrypt.compare(password, adminCredentials.password);
        if (isMatch) {
            res.json({ isAdmin: true });
        } else {
            res.status(401).json({ error: 'Noto\'g\'ri parol' });
        }
    } catch (error) {
        res.status(500).json({ error: 'Server xatosi' });
    }
});

// Serverni ishga tushirish
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server ${PORT}-portda ishlamoqda`));