const jwt = require('jsonwebtoken');
const config = require('../config');
const User = require('../models/User');

const verifyAccessToken = (req, res, next) => {
  const token = req.cookies['access_token'];
  if (!token) return res.status(401).json({ message: 'Unauthorized' });
  try {
    const payload = jwt.verify(token, config.jwtSecret);
    req.user = payload;
    next();
  } catch (err) {
    return res.status(401).json({ message: 'Invalid or expired token' });
  }
};

module.exports = { verifyAccessToken };
