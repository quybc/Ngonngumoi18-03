const crypto = require('crypto');
const fs = require('fs');
try {
    const privKeyString = fs.readFileSync('private.pem');
    const privKey = crypto.createPrivateKey(privKeyString);
    const pubKey = crypto.createPublicKey(privKey);
    fs.writeFileSync('public.pem', pubKey.export({ type: 'spki', format: 'pem'}));
    console.log('public.pem created successfully!');
} catch (error) {
    console.error('Error:', error.message);
}
