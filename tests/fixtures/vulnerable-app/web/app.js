// App de ejemplo con fallos a propósito (para probar repo-guardian).
const express = require("express");
const cors = require("cors");
const app = express();
app.use(cors());

app.get("/user", (req, res) => {
  db.query(`SELECT * FROM users WHERE id = ${req.query.id}`);
});

function render(el, html) {
  el.innerHTML = html;
}

function login(token) {
  localStorage.setItem("authToken", token);
}
