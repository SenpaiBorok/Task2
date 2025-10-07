require('dotenv').config();
const fs = require('fs');
const https = require('https');
const express = require('express');
const helmet = require('helmet');
const mongoSanitize = require('express-mongo-sanitize');
const xss = require('xss-clean');
const cookieParser = require('cookie-parser');
const morgan = require('morgan');
const mongoose = require('mongoose');
const cors = require('cors');

const config = require('./config');
const authRoutes = require('./routes/auth');
const paymentRoutes = require('./routes/payments');
const { generalLimiter } = require('./middleware/rateLimiter');

const app = express();

// Logging (avoid logging bodies with sensitive fields)
app.use(morgan(':remote-addr :method :url :status :res[content-length] - :response-time ms'));

// Security headers + Content Security Policy
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"]
    }
  },
}));

// CORS for dev: allow frontend origin with credentials
app.use(cors({
  origin: config.frontendOrigin,
  credentials: true,
  methods: ['GET','POST','PUT','DELETE','OPTIONS']
}));

// Rate limits
app.use(generalLimiter);

// Body parsers + cookie parser
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// Prevent NoSQL injection / operator injection
app.use(mongoSanitize());

// XSS cleaning
app.use(xss());

// Routes
app.use('/auth', authRoutes);
app.use('/payments', paymentRoutes);

// Generic error handler (sanitize error output)
app.use((err, req, res, next) => {
  console.error('Unhandled error', err);
  res.status(500).json({ message: 'Internal server error' });
});

// Start server after DB connect
(async () => {
  try {
    await mongoose.connect(config.mongoUri, { useNewUrlParser: true, useUnifiedTopology: true });
    if (!config.cert.key || !config.cert.cert) {
      console.error('Missing TLS certificate files in /certs. Please create server.key and server.crt');
      process.exit(1);
    }
    const server = https.createServer({ key: config.cert.key, cert: config.cert.cert }, app);
    server.listen(config.port, () => {
      console.log(`HTTPS server listening on https://localhost:${config.port}`);
    });
  } catch (err) {
    console.error('Failed to start server', err);
    process.exit(1);
  }
})();
