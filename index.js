require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const User = require("./models/user");
const app = express();
app.use(express.json());
app.use(cookieParser());

//db connection
mongoose
  .connect("mongodb://127.0.0.1:27017/jwt_demo")
  .then(() => console.log("DB Connected"))
  .catch((err) => {
    console.error("DB error : ", err);
  });
app.get("/users", async (req, res) => {
  try {
    const users = await User.find({}, "username email");
    res.json(users);
  } catch (err) {
    res.status(500).json({ error: "Error Fetching" });
  }
});

app.post("/register", async (req, res) => {
  try {
    const { username, email, password } = req.body;

    const user = await User.findOne({ username });
    if (user) {
      return res.status(400).json({ error: "Username already exists" });
    }
    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = new User({ username, email, password: hashedPassword });

    await newUser.save();
    return res.json({ message: "User Registered" });
  } catch (err) {
    return res.status(500).json({ error: "Registration Failed" });
  }
});

app.post("/login", async (req, res) => {
  try {
    const { username, password } = req.body;
    const user = await User.findOne({ username });
    if (!user) {
      return res.status(401).json({ error: "User not found" });
    }
    const valid = await bcrypt.compare(password, user.password);
    if (!valid) {
      return res.status(401).json({ error: "Invalid Password" });
    }
    const token = jwt.sign(
      { _id: user._id, username: user.username },
      process.env.JWT_SECRET,
      { expiresIn: "15m" }
    );
    return res.json({ message: "Login Succesfull", token });
  } catch (err) {
    return res.status(401).json({ error: "Login Failed" });
  }
});

function authMiddleware(req, res, next) {
  const header = req.headers["authorization"];
  const token = header && header.split(" ")[1];

  if (!token) {
    return res.status(401).json({ message: "Token Required" });
  }
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    return res.json({ message: "Invalid" });
  }
}

app.get("/profile", authMiddleware, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select("-password");
    console.log("Decoded token payload:", req.user);
    if (!user) {
      return res.status(404).json({ message: "User Not Fetched" });
    }
    res.json({ message: "Profile Fetched", user });
  } catch (err) {
    res.status(500).json({ message: "Error Fetching" });
  }
});

app.listen(process.env.PORT, () => {
  console.log("Server Running");
});
