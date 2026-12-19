const fs = require("fs");
const path = require("path");
const FILE = path.join(__dirname, "data.json");
let data = { users: [], messages: [], groups: [], groupMembers: [], groupMessages: [] };
if (fs.existsSync(FILE)) {
  try { data = JSON.parse(fs.readFileSync(FILE, "utf8")); } catch { }
  if (!data.users) data.users = [];
  if (!data.messages) data.messages = [];
  if (!data.groups) data.groups = [];
  if (!data.groupMembers) data.groupMembers = [];
  if (!data.groupMessages) data.groupMessages = [];
}
let userSeq = data.users.reduce((m, u) => Math.max(m, u.id), 0);
let msgSeq = data.messages.reduce((m, x) => Math.max(m, x.id), 0);
let groupSeq = data.groups.reduce((m, g) => Math.max(m, g.id), 0);
let gmSeq = data.groupMessages.reduce((m, x) => Math.max(m, x.id), 0);
let saveTimer = null;
function save() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    fs.writeFileSync(FILE, JSON.stringify(data), "utf8");
  }, 100);
}
function genCode() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let s = "";
  for (let i = 0; i < 6; i++) s += chars[Math.floor(Math.random() * chars.length)];
  return s;
}
module.exports = {
  findUserByName(name) {
    return data.users.find(u => u.username === name);
  },
  findUserById(id) {
    return data.users.find(u => u.id === id);
  },
  listUsersExcept(id) {
    return data.users
      .filter(u => u.id !== id)
      .map(u => ({ id: u.id, username: u.username }));
  },
  createUser(username, pwd) {
    const u = { id: ++userSeq, username, pwd, created: Date.now() };
    data.users.push(u);
    save();
    return u;
  },
  addMessage(from_id, to_id, text, ts) {
    const m = { id: ++msgSeq, from_id, to_id, text, ts };
    data.messages.push(m);
    save();
    return m;
  },
  getConversation(a, b) {
    return data.messages
      .filter(m => (m.from_id === a && m.to_id === b) || (m.from_id === b && m.to_id === a))
      .slice(-500);
  },

  // ---------- 群聊 ----------
  createGroup(name, ownerId) {
    let code;
    do { code = genCode(); } while (data.groups.some(g => g.code === code));
    const g = { id: ++groupSeq, name, code, ownerId, created: Date.now() };
    data.groups.push(g);
    data.groupMembers.push({ gid: g.id, uid: ownerId, joined: Date.now() });
    save();
    return g;
  },
  getGroup(id) {
    return data.groups.find(g => g.id === id);
  },
  getGroupByCode(code) {
    return data.groups.find(g => g.code === code);
  },
  isMember(gid, uid) {
    return data.groupMembers.some(m => m.gid === gid && m.uid === uid);
  },
  addGroupMember(gid, uid) {
    if (this.isMember(gid, uid)) return false;
    data.groupMembers.push({ gid, uid, joined: Date.now() });
    save();
    return true;
  },
  listGroupsOf(uid) {
    const gids = new Set(data.groupMembers.filter(m => m.uid === uid).map(m => m.gid));
    return data.groups
      .filter(g => gids.has(g.id))
      .map(g => ({ id: g.id, name: g.name, code: g.code, ownerId: g.ownerId }));
  },
  listGroupMemberIds(gid) {
    return data.groupMembers.filter(m => m.gid === gid).map(m => m.uid);
  },
  addGroupMessage(gid, from_id, text, ts) {
    const m = { id: ++gmSeq, gid, from_id, text, ts };
    data.groupMessages.push(m);
    save();
    return m;
  },
  getGroupMessages(gid) {
    return data.groupMessages.filter(m => m.gid === gid).slice(-500);
  },
  removeGroupMember(gid, uid) {
    const before = data.groupMembers.length;
    data.groupMembers = data.groupMembers.filter(m => !(m.gid === gid && m.uid === uid));
    save();
    return data.groupMembers.length < before;
  },
  deleteGroup(gid) {
    data.groups = data.groups.filter(g => g.id !== gid);
    data.groupMembers = data.groupMembers.filter(m => m.gid !== gid);
    data.groupMessages = data.groupMessages.filter(m => m.gid !== gid);
    save();
  }
};
