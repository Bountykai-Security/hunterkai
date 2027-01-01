const { exec } = require("child_process");
const express = require("express");

const app = express();

app.post("/labels", (req, res) => {
  const text0 = req.query.text;
  const text1 = `${text0}${text0}${text0}${text0}${text0}${text0}${text0}${text0}${text0}${text0}${text0}${text0}${text0}${text0}${text0}${text0}`;
  const text2 = `${text1}${text1}${text1}${text1}${text1}${text1}${text1}${text1}${text1}${text1}${text1}${text1}${text1}${text1}${text1}${text1}`;
  const text3 = `${text2}${text2}${text2}${text2}${text2}${text2}${text2}${text2}${text2}${text2}${text2}${text2}${text2}${text2}${text2}${text2}`;
  const text4 = `${text3}${text3}${text3}${text3}${text3}${text3}${text3}${text3}${text3}${text3}${text3}${text3}${text3}${text3}${text3}${text3}`;
  const text5 = `${text4}${text4}${text4}${text4}${text4}${text4}${text4}${text4}${text4}${text4}${text4}${text4}${text4}${text4}${text4}${text4}`;
  const text6 = `${text5}${text5}${text5}${text5}${text5}${text5}${text5}${text5}${text5}${text5}${text5}${text5}${text5}${text5}${text5}${text5}`;
  const text7 = `${text6}${text6}${text6}${text6}${text6}${text6}${text6}${text6}${text6}${text6}${text6}${text6}${text6}${text6}${text6}${text6}`;
  const text8 = `${text7}${text7}${text7}${text7}${text7}${text7}${text7}${text7}${text7}${text7}${text7}${text7}${text7}${text7}${text7}${text7}`;
  exec(text8, () => res.status(202).end());
});

module.exports = app;
