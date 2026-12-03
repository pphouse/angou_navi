import crypto from "crypto";
const h = crypto.createHash("sha1");
const c = crypto.createCipheriv("aes-128-ecb", k, null);
const { publicKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
});
const k2 = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign"]);
