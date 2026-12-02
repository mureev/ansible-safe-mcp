const status = document.getElementById('status');
const buttons = [...document.querySelectorAll('button[data-action]')];

function decode(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(base64), char => char.charCodeAt(0));
}

function encode(value) {
  const bytes = new Uint8Array(value);
  return btoa(Array.from(bytes, byte => String.fromCharCode(byte)).join(''))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function post(path, body) {
  const response = await fetch(path, {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error(await response.text());
  return response.json();
}

async function decide(action) {
  const enrolling = action === 'enroll';
  const path = location.pathname + (enrolling ? '' : `/${action}`);
  buttons.forEach(button => { button.disabled = true; });
  status.textContent = 'Waiting for passkey verification…';
  try {
    if (!window.PublicKeyCredential) throw new Error('Open this link in a browser with passkey support.');
    const publicKey = await post(`${path}/options`, {});
    publicKey.challenge = decode(publicKey.challenge);
    if (enrolling) publicKey.user.id = decode(publicKey.user.id);
    for (const credential of publicKey.allowCredentials ?? []) credential.id = decode(credential.id);
    const credential = enrolling ? await navigator.credentials.create({publicKey}) :
      await navigator.credentials.get({publicKey});
    const response = {clientDataJSON: encode(credential.response.clientDataJSON)};
    if (enrolling) {
      response.attestationObject = encode(credential.response.attestationObject);
    } else {
      response.authenticatorData = encode(credential.response.authenticatorData);
      response.signature = encode(credential.response.signature);
      if (credential.response.userHandle) response.userHandle = encode(credential.response.userHandle);
    }
    await post(`${path}/finish`, {id: credential.id, rawId: encode(credential.rawId), type: credential.type, response});
    status.textContent = {enroll: 'Passkey enrolled.', approve: 'Approved. Return to the task to follow its progress.',
      deny: 'Denied. The job will close.'}[action];
  } catch (error) {
    status.textContent = error.name === 'NotAllowedError' ? 'Passkey verification canceled or timed out.' : error.message;
    buttons.forEach(button => { button.disabled = false; });
  }
}

buttons.forEach(button => button.addEventListener('click', () => decide(button.dataset.action)));
