const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const { MongoClient, ServerApiVersion, ObjectId } = require('mongodb');
require('dotenv').config();

const app = express();
const port = process.env.PORT || 5000;
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);

app.use(cors({
  origin: ['https://blood-donation-client-delta.vercel.app/', 'https://your-deployed-client.web.app'],
  credentials: true
}));
app.use(express.json());
app.use(cookieParser());

const uri = process.env.MONGODB_URI;

const client = new MongoClient(uri, {
  serverApi: { version: ServerApiVersion.v1, strict: true, deprecationErrors: true }
});

// ---- Custom Middlewares ----
const verifyToken = (req, res, next) => {
  const token = req.cookies?.token;
  if (!token) return res.status(401).send({ message: 'unauthorized access' });
  jwt.verify(token, process.env.ACCESS_TOKEN_SECRET, (err, decoded) => {
    if (err) return res.status(401).send({ message: 'unauthorized access' });
    req.decoded = decoded;
    next();
  });
};

async function run() {
  try {
    const usersCollection = client.db('bloodDonationDB').collection('users');
    const requestsCollection = client.db('bloodDonationDB').collection('donationRequests');
    const fundsCollection = client.db('bloodDonationDB').collection('funds');

    const verifyAdmin = async (req, res, next) => {
      const email = req.decoded.email;
      const user = await usersCollection.findOne({ email });
      if (!user || user.role !== 'admin') return res.status(403).send({ message: 'forbidden access' });
      next();
    };

    const verifyAdminOrVolunteer = async (req, res, next) => {
      const email = req.decoded.email;
      const user = await usersCollection.findOne({ email });
      if (!user || (user.role !== 'admin' && user.role !== 'volunteer')) {
        return res.status(403).send({ message: 'forbidden access' });
      }
      next();
    };

    // ---- Create Payment Intent ----
    app.post('/create-payment-intent', verifyToken, async (req, res) => {
      const { amount } = req.body;
      if (!amount || amount <= 0) {
        return res.status(400).send({ message: 'Invalid amount' });
      }

      const paymentIntent = await stripe.paymentIntents.create({
        amount: Math.round(amount * 100),
        currency: 'usd',
        payment_method_types: ['card'],
      });

      res.send({ clientSecret: paymentIntent.client_secret });
    });

    // ---- JWT ----
    app.post('/jwt', async (req, res) => {
      const userData = req.body;
      const token = jwt.sign(userData, process.env.ACCESS_TOKEN_SECRET, { expiresIn: '7d' });
      res.cookie('token', token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'strict'
      }).send({ success: true });
    });

    app.post('/logout', async (req, res) => {
      res.clearCookie('token', { maxAge: 0 }).send({ success: true });
    });

    // ---- Users ----
    app.post('/users', async (req, res) => {
      const user = req.body;
      const existing = await usersCollection.findOne({ email: user.email });
      if (existing) return res.send({ message: 'user already exists', insertedId: null });
      user.role = 'donor';
      user.status = 'active';
      const result = await usersCollection.insertOne(user);
      res.send(result);
    });

    app.get('/users/role/:email', async (req, res) => {
      const email = req.params.email;
      const user = await usersCollection.findOne({ email });
      res.send({ role: user?.role, status: user?.status });
    });

    app.get('/users/:email', verifyToken, async (req, res) => {
      const email = req.params.email;
      const user = await usersCollection.findOne({ email });
      res.send(user);
    });

    app.patch('/users/:email', verifyToken, async (req, res) => {
      const email = req.params.email;
      const updatedData = req.body;
      const result = await usersCollection.updateOne(
        { email },
        { $set: updatedData }
      );
      res.send(result);
    });

    app.get('/users', verifyToken, verifyAdmin, async (req, res) => {
      const { status, page = 0, limit = 10 } = req.query;
      const query = status ? { status } : {};
      const users = await usersCollection.find(query)
        .skip(parseInt(page) * parseInt(limit))
        .limit(parseInt(limit))
        .toArray();
      const total = await usersCollection.countDocuments(query);
      res.send({ users, total });
    });

    app.patch('/users/status/:id', verifyToken, verifyAdmin, async (req, res) => {
      const id = req.params.id;
      const { status } = req.body;
      const result = await usersCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { status } }
      );
      res.send(result);
    });

    app.patch('/users/role/:id', verifyToken, verifyAdmin, async (req, res) => {
      const id = req.params.id;
      const { role } = req.body;
      const result = await usersCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { role } }
      );
      res.send(result);
    });

    // ---- Donation Requests ----
    app.post('/donation-requests', verifyToken, async (req, res) => {
      const request = req.body;
      const requester = await usersCollection.findOne({ email: request.requesterEmail });
      if (requester?.status === 'blocked') {
        return res.status(403).send({ message: 'blocked users cannot create requests' });
      }
      request.donationStatus = 'pending';
      const result = await requestsCollection.insertOne(request);
      res.send(result);
    });

    app.get('/donation-requests/pending', async (req, res) => {
      const result = await requestsCollection.find({ donationStatus: 'pending' }).toArray();
      res.send(result);
    });

    app.get('/donation-requests/:id', verifyToken, async (req, res) => {
      const id = req.params.id;
      const result = await requestsCollection.findOne({ _id: new ObjectId(id) });
      res.send(result);
    });

    app.get('/donation-requests', verifyToken, async (req, res) => {
      const { email, status, page = 0, limit = 10, scope } = req.query;
      let query = {};
      if (scope === 'mine') query.requesterEmail = email;
      if (status) query.donationStatus = status;

      const result = await requestsCollection.find(query)
        .sort({ _id: -1 })
        .skip(parseInt(page) * parseInt(limit))
        .limit(parseInt(limit))
        .toArray();
      const total = await requestsCollection.countDocuments(query);
      res.send({ requests: result, total });
    });

    app.get('/donation-requests/recent/:email', verifyToken, async (req, res) => {
      const email = req.params.email;
      const result = await requestsCollection.find({ requesterEmail: email })
        .sort({ _id: -1 }).limit(3).toArray();
      res.send(result);
    });

    app.patch('/donation-requests/:id', verifyToken, async (req, res) => {
      const id = req.params.id;
      const updatedData = req.body;
      const result = await requestsCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: updatedData }
      );
      res.send(result);
    });

    app.patch('/donation-requests/donate/:id', verifyToken, async (req, res) => {
      const id = req.params.id;
      const { donorName, donorEmail } = req.body;
      const result = await requestsCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { donationStatus: 'inprogress', donorInfo: { name: donorName, email: donorEmail } } }
      );
      res.send(result);
    });

    app.patch('/donation-requests/status/:id', verifyToken, verifyAdminOrVolunteer, async (req, res) => {
      const id = req.params.id;
      const { donationStatus } = req.body;
      const result = await requestsCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { donationStatus } }
      );
      res.send(result);
    });

    app.delete('/donation-requests/:id', verifyToken, async (req, res) => {
      const id = req.params.id;
      const result = await requestsCollection.deleteOne({ _id: new ObjectId(id) });
      res.send(result);
    });

    // ---- Stats (admin home) ----
    app.get('/stats', verifyToken, verifyAdminOrVolunteer, async (req, res) => {
      const totalUsers = await usersCollection.countDocuments({ role: 'donor' });
      const totalRequests = await requestsCollection.countDocuments();
      const funds = await fundsCollection.find().toArray();
      const totalFunding = funds.reduce((sum, f) => sum + f.amount, 0);
      res.send({ totalUsers, totalRequests, totalFunding });
    });

    // ---- Funds ----
    app.get('/funds', verifyToken, async (req, res) => {
      const result = await fundsCollection.find().sort({ _id: -1 }).toArray();
      res.send(result);
    });

    app.post('/funds', verifyToken, async (req, res) => {
      const fund = req.body;
      const result = await fundsCollection.insertOne(fund);
      res.send(result);
    });

    await client.db("admin").command({ ping: 1 });
    console.log("Connected to MongoDB!");
  } finally {
    // keep connection open
  }
}
run().catch(console.dir);

app.get('/', (req, res) => res.send('Blood Donation server running'));
app.listen(port, () => console.log(`Server running on port ${port}`));