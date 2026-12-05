const { exec } = require("child_process");
const crypto = require("crypto");

function run(userInput) {
  exec("ls " + userInput);
  eval(userInput);
  const h = crypto.createHash("md5").update(userInput).digest("hex");
  document.getElementById("out").innerHTML = userInput;
  db.query("SELECT * FROM users WHERE id = " + userInput);
  // eval(commentedOutAndIgnored)
  return h;
}
const api_key = "sk_live_abcdefghijklmnop1234";
