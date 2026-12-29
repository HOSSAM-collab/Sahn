const admin = require('firebase-admin');
module.exports = async (req, res) => {
  try {
    if (req.method !== 'POST') return res.status(405).end();
    if (!admin.apps.length) admin.initializeApp({ credential: admin.credential.cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)) });
    const t = await admin.auth().verifyIdToken((req.headers.authorization || '').replace('Bearer ', ''));
    const get = async id => (await admin.firestore().doc('members/' + id).get()).data();
    const { uid, password } = req.body;
    const me = await get(t.uid), u = await get(uid);
    const ok = me && u && me.active && (me.role === 'owner' || (me.role === 'partner' && u.role === 'emp' && (me.pids || []).includes(u.pid)));
    if (!ok) return res.status(403).end();
    if (String(password).length < 8) return res.status(400).end();
    await admin.auth().updateUser(uid, { password });
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).end(); }
};
