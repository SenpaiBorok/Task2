const express = require('express');
const Payment = require('../models/Payment');
const { verifyAccessToken } = require('../middleware/auth');
const { paymentValidation, validate } = require('../middleware/validators');
const config = require('../config');

const router = express.Router();

// Create payment (protected)
router.post('/', verifyAccessToken, paymentValidation, validate, async (req, res) => {
  try {
    // Double-submit CSRF protection
    const csrfCookie = req.cookies[config.csrfCookieName];
    const csrfHeader = req.header('x-csrf-token');
    if (!csrfCookie || !csrfHeader || csrfCookie !== csrfHeader) {
      return res.status(403).json({ message: 'Invalid CSRF token' });
    }

    const userId = req.user.uid;
    const payload = {
      user: userId,
      payeeName: req.body.payeeName,
      payeeAccount: req.body.payeeAccount,
      swift: req.body.swift.toUpperCase(),
      currency: req.body.currency,
      amount: req.body.amount,
      reference: req.body.reference || '',
      status: 'pending'
    };

    const payment = new Payment(payload);
    await payment.save();

    // Return redacted response (no payeeAccount)
    res.status(201).json(payment.toRedactedJSON());
  } catch (err) {
    console.error('create payment error', err);
    res.status(500).json({ message: 'Server error' });
  }
});

// List payments for the authenticated user
router.get('/', verifyAccessToken, async (req, res) => {
  try {
    const userId = req.user.uid;
    const payments = await Payment.find({ user: userId }).select('-payeeAccount -__v').sort({ createdAt: -1 });
    res.json(payments);
  } catch (err) {
    console.error('list payments error', err);
    res.status(500).json({ message: 'Server error' });
  }
});

module.exports = router;
