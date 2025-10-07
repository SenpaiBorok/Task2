const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const speakeasy = require('speakeasy');
const { v4: uuidv4 } = require('uuid');

const User = require('../models/User');
const config = require('../config');
const { registerValidation, loginValidation, validate } = require('../middleware/validators');
const { authLimiter } = require('../middleware/rateLimiter');
const { redactSensitive } = require('../middleware/sanitizeLogger');

const router = express.Router();

// Register
router.post('/register', authLimiter, registerValidation, validate, async (req, res) => {
  try {
    const { fullName, email, accountNumber, password } = req.body;
    if (await User.findOne({ accountNumber })) return res.status(400).json({ message: 'Account number already exists' });
    if (await User.findOne({ email })) return res.status(400).json({ message: 'Email already used' });

    const saltRounds = config.saltRounds || 12;
    const passwordHash = await bcrypt.hash(password, saltRounds);

    const user = new User({ fullName, email, accountNumber, passwordHash });
    await user.save();

    res.status(201).json({ message: 'Registered' });
  } catch (err) {
    console.error('register error', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Login
router.post('/login', authLimiter, loginValidation, validate, async (req, res) => {
  try {
    const { accountNumber, password } = req.body;
    const user = await User.findOne({ accountNumber });
    if (!user) return res.status(401).json({ message: 'Invalid credentials' });

    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) return res.status(401).json({ message: 'Invalid credentials' });

    // If user has 2FA enabled: require TOTP verify
    if (user.is2FAEnabled) {
      const tempToken = jwt.sign({ uid: user._id, twofa: true }, config.jwtSecret, { expiresIn: '5m' });
      return res.json({ message: '2fa_required', tempToken });
    }

    // issue tokens
    const accessToken = jwt.sign({ uid: user._id }, config.jwtSecret, { expiresIn: config.jwtExpiresIn });
    const refreshToken = jwt.sign({ uid: user._id }, config.refreshSecret, { expiresIn: config.refreshExpiresIn });

    // Set cookies (HttpOnly, Secure, SameSite=strict)
    res.cookie('access_token', accessToken, {
      httpOnly: true,
      sameSite: 'strict',
      secure: true,
      maxAge: 15 * 60 * 1000
    });
    res.cookie('refresh_token', refreshToken, {
      httpOnly: true,
      sameSite: 'strict',
      secure: true,
      maxAge: 7 * 24 * 60 * 60 * 1000
    });

    // Double-submit CSRF token (readable cookie)
    const csrfToken = uuidv4();
    res.cookie(config.csrfCookieName, csrfToken, { httpOnly: false, sameSite: 'strict', secure: true });

    res.json({ message: 'ok' });
  } catch (err) {
    console.error('login error', redactSensitive(req.body));
    res.status(500).json({ message: 'Server error' });
  }
});

// Verify 2FA TOTP and finalize login
router.post('/verify-2fa', authLimiter, async (req, res) => {
  try {
    const { tempToken, code } = req.body;
    if (!tempToken || !code) return res.status(400).json({ message: 'Missing fields' });

    let payload;
    try {
      payload = jwt.verify(tempToken, config.jwtSecret);
    } catch (err) {
      return res.status(401).json({ message: 'Invalid or expired temp token' });
    }
    if (!payload.twofa) return res.status(401).json({ message: 'Bad token' });

    const user = await User.findById(payload.uid);
    if (!user || !user.twoFASecret) return res.status(400).json({ message: '2FA not set up' });

    const verified = speakeasy.totp.verify({
      secret: user.twoFASecret,
      encoding: 'base32',
      token: code,
      window: 1
    });

    if (!verified) return res.status(401).json({ message: 'Invalid 2FA code' });

    // issue full tokens
    const accessToken = jwt.sign({ uid: user._id }, config.jwtSecret, { expiresIn: config.jwtExpiresIn });
    const refreshToken = jwt.sign({ uid: user._id }, config.refreshSecret, { expiresIn: config.refreshExpiresIn });

    res.cookie('access_token', accessToken, {
      httpOnly: true,
      sameSite: 'strict',
      secure: true,
      maxAge: 15 * 60 * 1000
    });
    res.cookie('refresh_token', refreshToken, {
      httpOnly: true,
      sameSite: 'strict',
      secure: true,
      maxAge: 7 * 24 * 60 * 60 * 1000
    });

    const csrfToken = uuidv4();
    res.cookie(config.csrfCookieName, csrfToken, { httpOnly: false, sameSite: 'strict', secure: true });

    res.json({ message: 'ok' });
  } catch (err) {
    console.error('verify-2fa error', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// 2FA Setup (user must be authenticated)
const { verifyAccessToken } = require('../middleware/auth');
router.post('/2fa-setup', verifyAccessToken, async (req, res) => {
  try {
    const user = await User.findById(req.user.uid);
    if (!user) return res.status(404).json({ message: 'User not found' });

    const secret = speakeasy.generateSecret({ name: `Task2Portal (${user.email})` });
    user.twoFASecret = secret.base32;
    user.is2FAEnabled = true;
    await user.save();

    // Return otpauth_url so frontend can display QR
    res.json({ otpauth_url: secret.otpauth_url });
  } catch (err) {
    console.error('2fa setup error', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// Logout
router.post('/logout', verifyAccessToken, async (req, res) => {
  try {
    res.clearCookie('access_token');
    res.clearCookie('refresh_token');
    res.clearCookie(config.csrfCookieName);
    res.json({ message: 'logged_out' });
  } catch (err) {
    res.status(500).json({ message: 'Server error' });
  }
});

module.exports = router;
