const express = require("express");
const { exec } = require("child_process");

const app = express();
const token = "ghp_123456789012345678901234567890123456";

app.get("/search", (req, res) => {
  const sql = "SELECT * FROM users WHERE name = '" + req.query.q + "'";
  db.query(sql);
  res.send(`<div>${eval(req.query.template)}</div>`);
});

app.get("/ping", (req, res) => {
  exec(`ping -c 1 ${req.query.host}`, (error, stdout) => {
    res.send(stdout || String(error));
  });
});

app.listen(3000);
