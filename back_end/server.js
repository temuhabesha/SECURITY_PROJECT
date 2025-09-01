const express = require('express');
const mongoose = require('mongoose');
const bodyParser = require('body-parser');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const crypto = require('crypto');
const helmet = require('helmet');
const cors = require('cors')
require('dotenv').config();


const app = express();
app.use(bodyParser.json());
app.use(cors());
app.use(helmet());

// MongoDB connection
mongoose.connect('mongodb://localhost:27017/securityDemo', {});

// User Schema
const userSchema = new mongoose.Schema({
  email: { type: String, unique: true, required: true },
  password: { type: String, required: true },
  failedAttempts: { type: Number, default: 0 },
  lockUntil: { type: Date, default: null },
  resetToken: String,
  resetTokenExpiration: Date,
});

const User = mongoose.model('User', userSchema);


// Middleware to check account lockout
const checkAccountLock = async (req, res, next) => {
  const user = await User.findOne({ email: req.body.email });

  if (user) {
    if (user.lockUntil && user.lockUntil > Date.now()) {
      console.log(user.lockUntil)
      console.log(user.lockUntil > Date.now())
       return res.status(403).send('Account is temporarily locked.');
    }
  }
  next();
};


// Log login attempts
app.post('/login',checkAccountLock, async (req, res) => {
  const { email, password } = req.body;
  const user = await User.findOne({ email });
  if (!user) {
    return res.status(401).send('Invalid email');
  }

  // const isMatch = await bcrypt.compare(password, user.password);
  const isMatch = password == user.password;
  
  if (!isMatch) {
    user.failedAttempts += 1;
    if (user.failedAttempts >= 5) {
      user.lockUntil = new Date(Date.now() + 15 * 60 * 1000); // Lock account for 15 minutes
      user.failedAttempts = 0; // Reset attempts
    }
    await user.save();
    return res.status(401).send('Invalid password.');

  }
  // Reset failed attempts
  user.failedAttempts = 0;
  user.lockUntil = null;
  await user.save();

  const token = jwt.sign({ id: user._id, email: user.email }, process.env.JWT_SECRET, { expiresIn: '1h' });
  return res.send({ token });
});

// Password reset
app.post('/forgot-password', async (req, res) => {
  const { email } = req.body;
  const user = await User.findOne({ email });

  if (!user) return res.status(404).send('User not found.');

  const token = crypto.randomBytes(32).toString('hex');
  user.resetToken = token;
  user.resetTokenExpiration = Date.now() + 3600000; // Token valid for 1 hour
  await user.save();

  res.send(process.env.EMAIL)
    
  const transporter = nodemailer.createTransport({
    service: 'Gmail',
    auth: {
      user: process.env.EMAIL,
      pass: process.env.PASSWORD,
    },
  });

  const resetLink = `http://localhost:5000/reset-password/${token}`;
  await transporter.sendMail({
    from: process.env.EMAIL,
    to: email,
    subject: 'Password Reset',
    html: `<p>You requested a password reset. Click <a href="${resetLink}">here</a> to reset your password.</p>`,
  });

  res.send('Reset link sent to your email.');
});

// Reset password
app.post('/reset-password/:token', async (req, res) => {
  const { token } = req.params;
  const { newPassword } = req.body;

  const user = await User.findOne({
    resetToken: token,
    resetTokenExpiration: { $gt: Date.now() },
  });

  if (!user) return res.status(400).send('Invalid or expired token.');

  user.password = await bcrypt.hash(newPassword, 10);
  user.resetToken = undefined;
  user.resetTokenExpiration = undefined;
  await user.save();

  res.send('Password reset successful.');
});

// Simulate buffer overflow vulnerability
app.post('/simulate-buffer-overflow', (req, res) => {
  const input = req.body.input;

  try {
    const buffer = Buffer.alloc(16);
    buffer.write(input); // Vulnerable to overflow if input exceeds buffer size
    res.send('Input processed.');
  } catch (err) {
    res.status(500).send('Buffer overflow detected.');
  }
});


const PORT = 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
