import React, { useState, useEffect } from 'react';

function App() {
  const [serverKey, setServerKey] = useState(null);
  const [decryptedResponse, setDecryptedResponse] = useState(null);
  const [logs, setLogs] = useState([]);

  useEffect(() => {
    fetch('http://localhost:8000/public-key')
      .then(res => res.json())
      .then(data => importRsaKey(data.public_key));
  }, []);

  const addLog = (msg) => setLogs(prev => [...prev, msg]);

  async function importRsaKey(pem) {
    const binaryDer = str2ab(atob(pem.replace(/(-----(BEGIN|END) PUBLIC KEY-----|\n)/g, '')));
    const key = await window.crypto.subtle.importKey(
      "spki", binaryDer,
      { name: "RSA-OAEP", hash: "SHA-256" },
      true, ["encrypt"]
    );
    setServerKey(key);
  }

  async function sendSecureTransaction() {
    if (!serverKey) return;
    setDecryptedResponse(null);
    addLog("--- Starting Bidirectional Secure Transaction ---");

    const aesKey = await window.crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      true, ["encrypt", "decrypt"]
    );

    const payload = JSON.stringify({ path: "/balance", reason: "audit" });
    const reqIv = window.crypto.getRandomValues(new Uint8Array(12));
    const encryptedReq = await window.crypto.subtle.encrypt(
      { name: "AES-GCM", iv: reqIv },
      aesKey,
      new TextEncoder().encode(payload)
    );

    const rawAesKey = await window.crypto.subtle.exportKey("raw", aesKey);
    const wrappedKey = await window.crypto.subtle.encrypt(
      { name: "RSA-OAEP" },
      serverKey,
      rawAesKey
    );

    const reqBody = {
      enc_session_key: ab2base64(wrappedKey),
      iv: ab2base64(reqIv),
      ciphertext: ab2base64(encryptedReq.slice(0, -16)),
      tag: ab2base64(encryptedReq.slice(-16))
    };

    addLog("Sending Encrypted Request...");

    const res = await fetch('http://localhost:8000/secure-gateway', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reqBody)
    });

    const encryptedRes = await res.json();
    addLog("Received Encrypted Response (Opaque blob)");

    try {
      const resIv = base642ab(encryptedRes.iv);
      const resCipher = base642ab(encryptedRes.ciphertext);
      const resTag = base642ab(encryptedRes.tag);

      const combinedData = new Uint8Array(resCipher.byteLength + resTag.byteLength);
      combinedData.set(new Uint8Array(resCipher), 0);
      combinedData.set(new Uint8Array(resTag), resCipher.byteLength);

      const decryptedBytes = await window.crypto.subtle.decrypt(
        { name: "AES-GCM", iv: resIv },
        combinedData
      );

      const jsonResponse = JSON.parse(new TextDecoder().decode(decryptedBytes));
      setDecryptedResponse(jsonResponse);
      addLog("Successfully Decrypted Response in Memory!");

    } catch (e) {
      addLog("Decryption Failed: " + e.message);
    }
  }

  function str2ab(str) {
    const buf = new ArrayBuffer(str.length);
    const bufView = new Uint8Array(buf);
    for (let i = 0; i < str.length; i++) bufView[i] = str.charCodeAt(i);
    return buf;
  }
  function ab2base64(buf) {
    return btoa(String.fromCharCode.apply(null, new Uint8Array(buf)));
  }
  function base642ab(base64) {
    const binary_string = atob(base64);
    const len = binary_string.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) bytes[i] = binary_string.charCodeAt(i);
    return bytes.buffer;
  }

  return (
    <div style={{ padding: '20px', fontFamily: 'monospace' }}>
      <h3>Secure Memory-Only Decryption Demo</h3>
      <button onClick={sendSecureTransaction}>Fetch Secure Balance</button>

      <div style={{ marginTop: '20px', background: '#eef', padding: '10px' }}>
        <strong>Decrypted Data (RAM Only):</strong>
        <pre>{decryptedResponse ? JSON.stringify(decryptedResponse, null, 2) : "LOCKED"}</pre>
      </div>

      <div style={{ marginTop: '20px', background: '#333', color: '#0f0', padding: '10px' }}>
        <strong>Network Logs:</strong>
        {logs.map((l, i) => <div key={i}>{l}</div>)}
      </div>
    </div>
  );
}

export default App;