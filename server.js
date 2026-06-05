require('dotenv').config();
const express = require('express');
const path = require('path');
const bcrypt = require('bcrypt');
const db = require('./config');
const multer = require('multer');
const fs = require('fs');
const cors = require('cors');
const http = require('http');
const WebSocket = require('ws');
const session = require('express-session');
const nodemailer = require('nodemailer');
const tempVerifications = {};
const crypto = require('crypto');


const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ server });
const port = 2000;

// Multer setup
const upload = multer({ 
    storage: multer.diskStorage({
        destination: (req, file, cb) => {
            const dir = 'uploads/';
            if (!fs.existsSync(dir)) fs.mkdirSync(dir);
            cb(null, dir);
        },
        filename: (req, file, cb) => {
            cb(null, Date.now() + path.extname(file.originalname));
        }
    })
});
const paymentProofUpload = multer({ dest: 'uploads/payment_proofs/' });

// Middleware
app.use(cors());
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static('public'));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));
app.use(session({
    secret: process.env.SESSION_SECRET || 'default-secret-key-change-this',
    resave: false,
    saveUninitialized: false,
    cookie: { maxAge: 24 * 60 * 60 * 1000 } // 1 day
}));

// WebSocket clients
const clients = new Set();
wss.on('connection', (ws) => {
    clients.add(ws);
    ws.on('close', () => clients.delete(ws));
});

function broadcastUpdate(message) {
    clients.forEach(client => {
        if (client.readyState === WebSocket.OPEN) {
            client.send(JSON.stringify(message));
        }
    });
}

function requireLogin(req, res, next) {
    if (!req.session.user) {
        return res.redirect('/customer-login');
    }
    next();
}

function requireLoginJson(req, res, next) {
    if (!req.session.user) {
        return res.status(401).json({ status: 'error', message: 'Login required' });
    }
    next();
}


// Static Pages
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'views/Home/Homepage.html')));
app.get('/Homepage.html', (req, res) => res.sendFile(path.join(__dirname, 'views/Home/Homepage.html')));
app.get('/role-selection.html', (req, res) => res.sendFile(path.join(__dirname, 'views/Account/role-selection.html')));
app.get('/staff-login', (req, res) => res.sendFile(path.join(__dirname, 'views/Account/staff-login.html')));
app.get('/customer-login', (req, res) => res.sendFile(path.join(__dirname, 'views/Account/customer-login.html')));
app.get('/customer-signup', (req, res) => res.sendFile(path.join(__dirname, 'views/Account/customer-signup.html')));
app.get('/booking.html', requireLogin, (req, res) => res.sendFile(path.join(__dirname, 'views/Customer/booking.html')));
app.get('/staff-dashboard', (req, res) => res.sendFile(path.join(__dirname, 'views/Staff/staff-dashboard.html')));
app.get('/book-room.html', (req, res) => res.sendFile(path.join(__dirname, 'views/Customer/book-room.html')));
app.get('/room', (req, res) => res.sendFile(path.join(__dirname, 'views/Customer/book-room.html')));
app.get('/book-room1.html', (req, res) => res.sendFile(path.join(__dirname, 'views/Customer/book-room1.html')));
app.get('/api/session', (req, res) => {
    res.json({ loggedIn: !!req.session.user });
});
app.get('/Payment&Receipt/payment.html', (req, res) => {res.sendFile(path.join(__dirname, 'views/Payment&Receipt/payment.html'));});
app.get('/Payment&Receipt/receipt.html', (req, res) => {res.sendFile(path.join(__dirname, 'views/Payment&Receipt/receipt.html'));});
app.get('/logout', (req, res) => {req.session.destroy(() => {res.redirect('/');});
});

// Auth - Customer
app.post("/customer-login", async (req, res) => {
    const { email, password } = req.body;
    db.query('SELECT * FROM users WHERE email = ?', [email], async (err, results) => {
        if (err || results.length === 0) return res.send("Invalid email or password.");
        const user = results[0];
        if (await bcrypt.compare(password, user.password)) {
            req.session.user = { id: user.id, email: user.email };
            res.redirect('/booking.html');
        } else {
            res.send("Invalid email or password.");
        }
    });
});

app.post('/request-password-reset', async (req, res) => {
  const { email } = req.body;
  const code = Math.floor(100000 + Math.random() * 900000).toString(); // 6-digit code
  db.query(
    'UPDATE users SET reset_token=?, reset_token_expiry=DATE_ADD(NOW(), INTERVAL 1 HOUR) WHERE email=?',
    [code, email],
    async (err, result) => {
      if (err || result.affectedRows === 0)
        return res.json({ status: 'fail', message: 'Email not found.' });

      // Send code via email
      let transporter = nodemailer.createTransport({
        service: 'gmail',
        auth: {
          user: process.env.EMAIL_USER,
          pass: process.env.EMAIL_PASSWORD
        }
      });

      await transporter.sendMail({
        from: `"Ayah Wan Hotel" <${process.env.EMAIL_USER}>`,
        to: email,
        subject: 'Password Reset Code',
        text: `Your password reset code is: ${code}`,
        html: `<p>Your password reset code is: <b>${code}</b></p>`
      });

      res.json({ status: 'success', message: 'Reset code sent to your email.' });
    }
  );
});

app.post('/customer-signup', async (req, res) => {
    const { name, phone, email, password } = req.body;
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        const sql = 'INSERT INTO users (name, phone, email, password) VALUES (?, ?, ?, ?)';
        db.query(sql, [name, phone, email, hashedPassword], (err, result) => {
            if (err) {
                return res.send('Signup failed');
            }
            res.redirect('/customer-login');
        });
    } catch (err) {
        res.send('Signup failed! Email already exist');
    }
});

app.post('/send-verification-code', async (req, res) => {
    const { name, phone, email, password } = req.body;
    // Generate 6-digit code
    const code = Math.floor(100000 + Math.random() * 900000).toString();
    tempVerifications[email] = { code, name, phone, password, created: Date.now() };

    // Send email
    let transporter = nodemailer.createTransport({
        // Use your SMTP config
        service: 'gmail',
        auth: {
            user: process.env.EMAIL_USER,
            pass: process.env.EMAIL_PASSWORD
        }
    });

    await transporter.sendMail({
        from: `"Ayah Wan Hotel" <${process.env.EMAIL_USER}>`,
        to: email,
        subject: 'Your Verification Code',
        text: `Your verification code is: ${code}`
    });

    res.json({ status: 'sent' });
});

app.post('/verify-signup', async (req, res) => {
    const { name, phone, email, password, code } = req.body;
    const record = tempVerifications[email];
    if (!record || record.code !== code) {
        return res.json({ status: 'fail', message: 'Invalid or expired code.' });
    }
    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);
    db.query('INSERT INTO users (name, phone, email, password) VALUES (?, ?, ?, ?)',
        [name, phone, email, hashedPassword], (err, result) => {
        if (err) return res.json({ status: 'fail', message: 'Signup failed or email already exists.' });
        delete tempVerifications[email];
        res.json({ status: 'success' });
    });
});

// Auth - Staff
// Example for staff login
app.post('/staff-login', (req, res) => {
    const { email, password } = req.body;
    db.query('SELECT * FROM staff WHERE email = ?', [email], (err, results) => {
        if (err || results.length === 0) {
            return res.send('Invalid email or password');
        }
        const staff = results[0];
        if (password === staff.password) {
            // Login success
            res.redirect('/staff-dashboard');
        } else {
            res.send('Invalid email or password');
        }
    });
});
// Booking Submission
app.post('/submit-booking', requireLoginJson, (req, res) => {
    const { roomId, roomType, roomRate, name, email, phone, guests, specialRequests, checkin, checkout } = req.body;
    if (!checkin || !checkout) {
        return res.status(400).json({ status: 'error', message: 'Check-in and check-out dates are required.' });
    }
    const sql = `INSERT INTO bookings (room_id, room_type, room_rate, name, email, phone, guests, special_requests, checkin, checkout)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`;
    const values = [roomId, roomType, roomRate, name, email, phone, guests, specialRequests || '', checkin, checkout];
    db.query(sql, values, (err, result) => {
        if (err) return res.status(500).json({ status: 'error' });

        // result.insertId is the new booking's ID
        db.query('UPDATE rooms SET status = ? WHERE roomNumber = ? AND status = "Available" LIMIT 1', ['Occupied', roomId], (err2) => {
            if (err2) return res.status(500).json({ status: 'error' });
            res.json({ status: 'success', message: 'Booking confirmed!', bookingId: result.insertId });
        });
    });
});


// Get all rooms
app.get('/api/rooms', (req, res) => {
    db.query('SELECT * FROM rooms', (err, results) => {
        if (err) return res.status(500).json({ success: false, message: err.message });
        res.json(results);
    });
});

// Add room
app.post('/api/rooms', upload.array('photos', 10), (req, res) => {
  const { roomNumber, roomType, price, description, floor } = req.body;
  const photoPaths = req.files.map(file => '/uploads/' + file.filename);
  db.query(
    'INSERT INTO rooms (roomNumber, roomType, price, status, description, floor, photos) VALUES (?, ?, ?, ?, ?, ?, ?)',
    [roomNumber, roomType, price, 'Available', description, floor, JSON.stringify(photoPaths)],
    (err, result) => {
      if (err) return res.status(500).json({ success: false, message: err.message });
      res.json({ success: true, message: 'Room added successfully!' });
    }
  );
});

// Update room
app.put('/api/rooms/:id', upload.array('photos', 10), (req, res) => {
  const { roomNumber, roomType, price, description, floor } = req.body;
  let sql, params;

  if (req.files && req.files.length > 0) {
    const photoPaths = req.files.map(file => '/uploads/' + file.filename);
    sql = 'UPDATE rooms SET roomNumber=?, roomType=?, price=?, description=?, floor=?, photos=? WHERE id=?';
    params = [roomNumber, roomType, price, description, floor, JSON.stringify(photoPaths), req.params.id];
  } else {
    sql = 'UPDATE rooms SET roomNumber=?, roomType=?, price=?, description=?, floor=? WHERE id=?';
    params = [roomNumber, roomType, price, description, floor, req.params.id];
  }

  db.query(sql, params, (err, result) => {
    if (err) return res.status(500).json({ success: false, message: err.message });
    res.json({ success: true, message: 'Room updated successfully!' });
  });
});

// Delete room
app.delete('/api/rooms/:id', (req, res) => {
  const id = req.params.id;
  db.query('DELETE FROM rooms WHERE id=?', [id], (err, result) => {
    if (err) return res.status(500).json({ success: false, message: err.message });
    res.json({ success: true, message: 'Room deleted successfully!' });
  });
});

// Payment submission route
app.post('/api/submit-payment', paymentProofUpload.single('paymentProof'), (req, res) => {
  const { bookingId } = req.body;
  let proofPath = '';
  if (req.file) {
    proofPath = '/uploads/payment_proofs/' + req.file.filename;
  }
  db.query(
    'UPDATE bookings SET payment_proof=?, payment_status=? WHERE id=?',
    [proofPath, 'Pending', bookingId],
    (err, result) => {
      if (err) return res.status(500).json({ success: false, message: err.message });
      res.json({ success: true, message: 'Payment submitted, awaiting verification.' });
    }
  );
});

app.get('/api/bookings-with-payments', (req, res) => {
  db.query(
    `SELECT id, name AS guest_name, room_id AS roomNumber, payment_proof, payment_status
     FROM bookings
     ORDER BY id DESC`,
    (err, results) => {
      if (err) return res.status(500).json([]);
      res.json(results);
    }
  );
});

app.post('/api/mark-paid', (req, res) => {
  const { bookingId } = req.body;
  // Get booking info (including email)
  db.query('SELECT * FROM bookings WHERE id=?', [bookingId], (err, results) => {
    if (err || results.length === 0) return res.status(500).json({ success: false, message: 'Booking not found.' });
    const booking = results[0];

    db.query('UPDATE bookings SET payment_status=? WHERE id=?', ['Paid', bookingId], async (err2) => {
      if (err2) return res.status(500).json({ success: false, message: err2.message });

      // Send receipt email
      let transporter = nodemailer.createTransport({
        service: 'gmail',
        auth: {
          user: process.env.EMAIL_USER,
          pass: process.env.EMAIL_PASSWORD
        }
      });

      const mailOptions = {
        from: `"Ayah Wan Hotel" <${process.env.EMAIL_USER}>`,
        to: booking.email,
        subject: 'Your Booking is Approved & Receipt',
        html: `
          <h2>Booking Approved</h2>
          <p>Dear ${booking.name},</p>
          <p>Your payment has been verified and your booking is confirmed!</p>
          <p><b>Booking Details:</b></p>
          <ul>
          <li>room ID: ${booking.room_id}</li>
            <li>Guest Name: ${booking.name}</li>
            <li>Room: ${booking.room_type}</li>
            <li>Check-in: ${booking.checkin}</li>
            <li>Check-out: ${booking.checkout}</li>
            <li>Total: RM${booking.room_rate}</li>
          </ul>
          <p>Thank you for choosing Ayah Wan Homestay!</p>
          <p>Show this receipt upon check-in.</p>
        `
      };

      try {
        await transporter.sendMail(mailOptions);
      } catch (e) {
        // Optionally log error, but still return success
      }

      res.json({ success: true });
    });
  });
});

app.post('/api/mark-rejected', (req, res) => {
  const { bookingId } = req.body;
  // Get booking info (including email)
  db.query('SELECT * FROM bookings WHERE id=?', [bookingId], (err, results) => {
    if (err || results.length === 0) return res.status(500).json({ success: false, message: 'Booking not found.' });
    const booking = results[0];

    db.query('DELETE FROM bookings WHERE id=?', [bookingId], async (err2) => {
      if (err2) return res.status(500).json({ success: false, message: err2.message });

      // Send rejection email
      let transporter = nodemailer.createTransport({
        service: 'gmail',
        auth: {
          user: process.env.EMAIL_USER,
          pass: process.env.EMAIL_PASSWORD
        }
      });

      const mailOptions = {
        from: `"Ayah Wan Hotel" <${process.env.EMAIL_USER}>`,
        to: booking.email,
        subject: 'Payment Rejected',
        html: `
          <h2>Payment Rejected</h2>
          <p>Dear ${booking.name},</p>
          <p>We are sorry, but your payment could not be verified and your booking has been rejected.</p>
          <p>If you believe this is a mistake, please contact us.</p>
        `
      };

      try {
        await transporter.sendMail(mailOptions);
      } catch (e) {
        // Optionally log error, but still return success
      }

      res.json({ success: true });
    });
  });
});

app.get('/api/available-rooms', (req, res) => {
  const { checkin, checkout } = req.query;
  if (!checkin || !checkout) {
    return res.status(400).json({ success: false, message: 'Missing dates' });
  }
  // Find rooms NOT booked for any overlapping period
  const sql = `
    SELECT * FROM rooms WHERE roomNumber NOT IN (
      SELECT room_id FROM bookings
      WHERE NOT (
        checkout <= ? OR checkin >= ?
      )
    ) AND status = 'Available'
  `;
  db.query(sql, [checkin, checkout], (err, results) => {
    if (err) return res.status(500).json({ success: false, message: err.message });
    res.json(results);
  });
});

function updateRoomStatuses() {
  const today = new Date().toISOString().slice(0, 10);

  // Step 1: Set all rooms to Available
  db.query('UPDATE rooms SET status = "Available"', (err) => {
    if (err) console.error(err);

    // Step 2: Set rooms to Occupied if there is a booking for today
    db.query(`
      UPDATE rooms
      JOIN bookings ON rooms.id = bookings.room_id
      SET rooms.status = 'Occupied'
      WHERE ? >= bookings.checkin AND ? < bookings.checkout
    `, [today, today], (err2) => {
      if (err2) console.error(err2);
    });
  });
}
// Call this on server start (and optionally on a schedule)
updateRoomStatuses();

app.put('/api/rooms/:id/maintenance', (req, res) => {
  const id = req.params.id;
  db.query('UPDATE rooms SET status=? WHERE id=?', ['Maintenance', id], (err, result) => {
    if (err) return res.status(500).json({ success: false, message: err.message });
    res.json({ success: true, message: 'Room set to Maintenance.' });
  });
});

app.put('/api/rooms/:id/available', (req, res) => {
  const id = req.params.id;
  db.query('UPDATE rooms SET status=? WHERE id=?', ['Available', id], (err, result) => {
    if (err) return res.status(500).json({ success: false, message: err.message });
    res.json({ success: true, message: 'Room set to Available.' });
  });
});

updateRoomStatuses();



app.get('/api/sales-records', (req, res) => {
  db.query(
    `SELECT id, name, room_id, room_type, room_rate, checkin, checkout, payment_status
     FROM bookings
     WHERE payment_status = 'Paid'
     ORDER BY id DESC`,
    (err, results) => {
      if (err) return res.status(500).json([]);
      res.json(results);
    }
  );
});

app.post('/reset-password-with-code', async (req, res) => {
  const { email, code, newPassword } = req.body;
  db.query(
    'SELECT reset_token, reset_token_expiry FROM users WHERE email=?',
    [email],
    async (err, results) => {
      if (err || results.length === 0)
        return res.json({ status: 'fail', message: 'Invalid email.' });

      const user = results[0];
      if (
        !user.reset_token ||
        user.reset_token !== code ||
        !user.reset_token_expiry ||
        new Date(user.reset_token_expiry) < new Date()
      ) {
        return res.json({ status: 'fail', message: 'Invalid or expired code.' });
      }

      const hashedPassword = await bcrypt.hash(newPassword, 10);
      db.query(
        'UPDATE users SET password=?, reset_token=NULL, reset_token_expiry=NULL WHERE email=?',
        [hashedPassword, email],
        (err2) => {
          if (err2)
            return res.json({ status: 'fail', message: 'Failed to reset password.' });
          res.json({ status: 'success', message: 'Password reset successful!' });
        }
      );
    }
  );
});

app.listen(2000, () => {
  console.log('Server running at http://localhost:2000');
});