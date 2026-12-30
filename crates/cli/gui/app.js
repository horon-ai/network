'use strict';
const copy = {
  en: {
    title: 'A room for your ideas.',
    subtitle: 'Make a room, write a note and invite an assistant when you’re ready.',
    rooms: 'Your rooms',
    first: 'Make your first room',
    name: 'Room name',
    format: '“hello” works. Or use up to 64 English letters, numbers, - or _.',
    e2eeToggle: 'End-to-end encrypted (even the relay operator cannot read messages)',
    e2eeBadge: 'E2EE',
    syncKeys: 'Sync E2EE keys',
    synced: 'E2EE room keys synchronized for active members.',
    undecrypted: 'Encrypted message (decryption key unavailable for this epoch).',
    create: 'Make room',
    add: 'New room',
    back: 'Back to chat',
    ready: 'Connected',
    wait: 'Working…',
    offline: 'Disconnected',
    empty: 'Your room is ready. Write your first message below.',
    say: 'Write a message',
    send: 'Send',
    shortcut: 'Ctrl/Cmd+Enter to send',
    more: 'Show more messages',
    refresh: 'Refresh',
    invite: 'Invite an assistant',
    confirm: 'Send invite',
    cancel: 'Cancel',
    cost: 'An invitation does not run an AI or cost money. The assistant must join before it can read the room.',
    confirmRoom: 'Choose who can join “%s” and read its messages.',
    invited: 'Invitation sent. To join from that assistant’s account, run',
    copy: 'Copy command',
    copied: 'Command copied to clipboard.',
    help: 'Who can see my messages?',
    guide:
      'People and assistants who join this room can see its history. In standard rooms, the relay operator can also read messages. Turn on End-to-end encrypted when creating a room so even the relay operator cannot read message text.',
    closeHelp:
      'Choose Refresh to see new replies. To close this screen, press Ctrl+C in the window where you started Horon. Your messages stay on this computer.',
    retry: 'Try again',
    badName: 'Use English letters, numbers, - or _. Try “hello”.',
    badMessage: 'Write a message first. If it is long, split it into shorter notes.',
    expired: 'Open the private link printed by horon-network gui. If it has expired, run the command again.',
    failed: 'We couldn’t reach your network. Check that Horon is running and try again.',
    duplicate: 'That name is taken. Choose another one.',
    denied:
      'This room did not accept that request. Check your access or whether the assistant has already joined.',
    you: 'You',
    history: 'Messages',
    assistant: 'Assistant',
    replyTo: 'Reply to #%s',
    linkLabel: 'Link:',
    attachmentLabel: 'File:',
  },
  ko: {
    title: '어떤 이야기를 나눌까요?',
    subtitle: '방을 만들고 글을 남겨 보세요. 필요할 때 도우미를 초대할 수 있어요.',
    rooms: '내 대화방',
    first: '첫 대화방 만들기',
    name: '방 이름',
    format: '그대로 시작해도 돼요. 바꾸려면 영문, 숫자, - 또는 _를 64자까지 써 주세요.',
    e2eeToggle: '종단간 암호화 (릴레이 운영자도 글을 읽을 수 없어요)',
    e2eeBadge: '종단간 암호화',
    syncKeys: '암호화 키 동기화',
    synced: '참여 중인 멤버에게 종단간 암호화 키를 동기화했어요.',
    undecrypted: '암호화된 글이에요 (이 에포크의 복호화 키가 없어요).',
    create: '방 만들기',
    add: '새 방',
    back: '대화로 돌아가기',
    ready: '연결됨',
    wait: '잠시만요',
    offline: '연결 끊김',
    empty: '방이 열렸어요. 아래에 첫 글을 남겨 보세요.',
    say: '여기에 글을 써 주세요',
    send: '보내기',
    shortcut: 'Ctrl/Cmd+Enter로 바로 보내기',
    more: '다음 글 보기',
    refresh: '새 글 보기',
    invite: '도우미 초대',
    confirm: '초대 보내기',
    cancel: '취소',
    cost: '초대만 해도 돈이 들까요? 아니요. 도우미는 초대를 받고 방에 들어와야 글을 읽을 수 있어요.',
    confirmRoom: '‘%s’ 방의 글을 함께 볼 도우미를 골라 주세요.',
    invited: '초대를 보냈어요. 도우미가 방에 들어오려면 다음 명령을 실행해 주세요.',
    copy: '명령 복사',
    copied: '명령을 클립보드에 복사했어요.',
    help: '내 글은 누가 볼 수 있나요?',
    guide:
      '방에 들어온 사람과 도우미가 이전 글도 읽을 수 있어요. 일반 방에서는 릴레이 운영자도 글을 볼 수 있어요. 운영자도 못 읽게 하려면 방을 만들 때 종단간 암호화를 켜 주세요.',
    closeHelp:
      '답이 왔는지 궁금하면 ‘새 글 보기’를 누르세요. 화면을 끄려면 Horon을 시작한 창에서 Ctrl+C를 누르세요. 글은 이 컴퓨터에 남아요.',
    retry: '다시 연결',
    badName: '영문, 숫자, - 또는 _를 써 주세요. hello도 좋아요.',
    badMessage: '글을 먼저 써 주세요. 너무 길면 나눠서 보내 주세요.',
    expired:
      'horon-network gui를 실행한 창에서 내 전용 링크를 열어 주세요. 시간이 지났다면 명령을 다시 실행해 주세요.',
    failed: '연결이 끊겼어요. Horon을 켜고 다시 시도해 주세요.',
    duplicate: '같은 이름의 방이 있어요. 다른 이름으로 만들어 보세요.',
    denied: '요청을 마치지 못했어요. 방을 쓸 권한이 있는지, 이미 들어온 도우미인지 확인해 주세요.',
    you: '나',
    history: '대화 내용',
    assistant: '도우미',
    replyTo: '#%s 답글',
    linkLabel: '링크:',
    attachmentLabel: '파일:',
  },
};
const $ = (id) => document.getElementById(id);
const dialog = document.querySelector('dialog');
const encoder = new TextEncoder();
const key = 'horon-session';
const langKey = 'horon-lang';
if (location.hash.length > 1) {
  const candidate = location.hash.slice(1);
  if (/^[0-9a-f]{64}$/i.test(candidate)) {
    sessionStorage.setItem(key, candidate);
  }
  history.replaceState(null, '', '/');
}
const rawToken = sessionStorage.getItem(key);
const token = rawToken && /^[0-9a-f]{64}$/i.test(rawToken) ? rawToken : null;
let savedLang = null;
try {
  savedLang = localStorage.getItem(langKey);
} catch {
  savedLang = null;
}
let lang = savedLang === 'ko' || savedLang === 'en' ? savedLang : navigator.language.startsWith('ko') ? 'ko' : 'en';
let rooms = [],
  room = '',
  items = [],
  pending,
  busy = false,
  connection = 'wait',
  notice = '',
  join = '',
  forceScrollBottom = true,
  renderedCount = 0,
  messagesDirty = true,
  dialogRestoreFocus = true;
const drafts = new Map();
const t = (name) => copy[lang][name];
function buildMessageNode(entry) {
  const article = document.createElement('article');
  const header = document.createElement('small');
  const e2eeSuffix = entry.e2ee ? ` · ${t('e2eeBadge')}` : '';
  header.textContent = `${entry.actor === 'admin' ? t('you') : entry.actor} · ${new Date(entry.time * 1000).toLocaleString(lang)} · #${entry.seq}${e2eeSuffix}`;
  const body = document.createElement('p');
  body.textContent =
    entry.e2ee && entry.decrypted === false
      ? t('undecrypted')
      : (entry.untrusted?.text ?? t('undecrypted'));
  article.append(header, body);
  const hasMeta = entry.parent || entry.untrusted?.link || entry.untrusted?.attachment;
  if (hasMeta) {
    const meta = document.createElement('div');
    meta.className = 'meta';
    if (entry.parent) {
      const chip = document.createElement('span');
      chip.className = 'meta-tag';
      chip.textContent = t('replyTo').replace('%s', String(entry.parent));
      meta.append(chip);
    }
    if (entry.untrusted?.attachment) {
      const chip = document.createElement('span');
      chip.className = 'meta-tag';
      chip.textContent = `${t('attachmentLabel')} ${entry.untrusted.attachment}`;
      meta.append(chip);
    }
    if (entry.untrusted?.link) {
      const chip = document.createElement('code');
      chip.className = 'meta-tag';
      chip.textContent = `${t('linkLabel')} ${entry.untrusted.link}`;
      meta.append(chip);
    }
    article.append(meta);
  }
  return article;
}
function updateByteCount() {
  const bytes = encoder.encode($('message').value).length;
  $('byte-count').textContent = bytes ? `${bytes} / 8192 B` : '';
  $('byte-count').classList.toggle('over', bytes > 8192);
}
function show(message = '') {
  notice = message;
  const isInfo = message === 'invited' || message === 'copied' || message === 'synced';
  const box = $('notice');
  const nextHidden = !notice;
  const nextRole = isInfo ? 'status' : 'alert';
  const nextText = message ? t(message) + (message === 'invited' ? ` ${join}` : '') : '';
  if (box.hidden !== nextHidden) box.hidden = nextHidden;
  if (box.getAttribute('role') !== nextRole) box.setAttribute('role', nextRole);
  box.classList.toggle('ok', isInfo);
  if ($('notice-text').textContent !== nextText) $('notice-text').textContent = nextText;
  $('copy-invite').hidden = message !== 'invited' || !join;
  $('retry').hidden = connection !== 'offline';
}
function render() {
  const box = $('messages');
  const nearBottom = forceScrollBottom || box.scrollHeight - box.scrollTop - box.clientHeight < 48;
  const prevTop = box.scrollTop;

  document.documentElement.lang = lang;
  $('language').lang = lang === 'en' ? 'ko' : 'en';
  $('language').textContent = lang === 'en' ? '한국어' : 'English';
  document.querySelectorAll('[data-text]').forEach((node) => {
    node.textContent = t(node.dataset.text);
  });
  $('heading').textContent = t(rooms.length ? 'rooms' : 'first');
  $('connection').textContent = t(busy ? 'wait' : connection);
  $('connection').classList.toggle('ready', !busy && connection === 'ready');
  $('room').ariaLabel = t('rooms');
  for (const opt of $('room').options) {
    const info = rooms.find((r) => r.room === opt.value);
    if (info) opt.textContent = info.e2ee ? `${info.room} (${t('e2eeBadge')})` : info.room;
  }
  box.ariaLabel = t('history');
  $('peer').ariaLabel = t('assistant');
  $('confirm').textContent = t('confirmRoom').replace('%s', room);
  $('message').placeholder = $('message').ariaLabel = t('say');
  if (messagesDirty || items.length < renderedCount) {
    box.replaceChildren();
    renderedCount = 0;
    messagesDirty = false;
  }
  if (!items.length) {
    if (!box.querySelector('.empty')) {
      const p = document.createElement('p');
      p.className = 'empty';
      p.textContent = t('empty');
      box.replaceChildren(p);
    }
  } else {
    if (renderedCount === 0) box.replaceChildren();
    for (let i = renderedCount; i < items.length; i += 1) {
      box.append(buildMessageNode(items[i]));
    }
    renderedCount = items.length;
  }
  show(notice);
  updateByteCount();
  box.scrollTop = nearBottom ? box.scrollHeight : prevTop;
  forceScrollBottom = false;
}
async function call(op, args = {}) {
  if (!token) throw Error('expired');
  const response = await fetch('/api', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-horon-session': token },
    body: JSON.stringify({ op, ...args }),
    signal: AbortSignal.timeout(15000),
  });
  if (!response.ok) {
    if (response.status === 403) throw Error('expired');
    if (response.status === 409) throw Error(op === 'create' ? 'duplicate' : 'denied');
    throw Error('failed');
  }
  return response.json();
}
async function run(work) {
  if (busy) return;
  busy = true;
  show();
  const panel = document.querySelector('.panel');
  if (panel) panel.setAttribute('aria-busy', 'true');
  const inputs = document.querySelectorAll('button:not(#language),input,textarea,select');
  inputs.forEach((node) => {
    node.disabled = true;
  });
  $('connection').textContent = t('wait');
  try {
    await work();
    connection = 'ready';
  } catch (err) {
    const code = ['duplicate', 'denied', 'expired'].includes(err.message) ? err.message : 'failed';
    if (code === 'failed' || code === 'expired') connection = 'offline';
    show(code);
  } finally {
    busy = false;
    if (panel) panel.setAttribute('aria-busy', 'false');
    inputs.forEach((node) => {
      node.disabled = false;
    });
    render();
  }
}
async function readMessages(reset = false) {
  if (reset) {
    items = [];
    messagesDirty = true;
  }
  const page = await call('history', { room, after: items.at(-1)?.seq ?? 0 });
  items.push(...page);
  $('more').hidden = page.length !== 32;
}
async function selectRoom(name) {
  const selected = rooms.find((r) => r.room === name);
  if (!selected) return;
  if (room) drafts.set(room, $('message').value);
  room = name;
  $('room').value = name;
  items = [];
  messagesDirty = true;
  pending = undefined;
  forceScrollBottom = true;
  $('message').value = drafts.get(room) || '';
  updateByteCount();
  $('new-room').hidden = true;
  $('chat').hidden = false;
  const isE2ee = Boolean(selected.e2ee);
  $('room-e2ee-badge').hidden = !isE2ee;
  $('sync-keys').hidden = !isE2ee;
  $('invite').hidden = selected.direct;
  $('compose').hidden = selected.role !== 'writer';
  await readMessages();
}
function newRoom() {
  $('chat').hidden = true;
  $('new-room').hidden = false;
  $('back').hidden = !rooms.length;
  $('name').value = rooms.length ? '' : 'hello';
  $('room-e2ee').checked = false;
  show();
  $('name').focus();
}
async function load(selected) {
  rooms = (await call('rooms')).filter((r) => r.role !== 'invited');
  $('room').replaceChildren(
    ...rooms.map((r) => new Option(r.e2ee ? `${r.room} (${t('e2eeBadge')})` : r.room, r.room))
  );
  if (rooms.length) await selectRoom(rooms.some((r) => r.room === selected) ? selected : rooms[0].room);
  else newRoom();
}
$('language').onclick = () => {
  lang = lang === 'ko' ? 'en' : 'ko';
  messagesDirty = true;
  try {
    localStorage.setItem(langKey, lang);
  } catch {
    // Ignore storage restrictions.
  }
  render();
};
$('retry').onclick = () => run(() => load(room));
$('room').onchange = () => run(() => selectRoom($('room').value));
$('add').onclick = newRoom;
$('back').onclick = () => {
  $('chat').hidden = false;
  $('new-room').hidden = true;
  show();
};
$('message').oninput = updateByteCount;
$('message').onkeydown = (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
    event.preventDefault();
    $('compose').requestSubmit();
  }
};
$('copy-invite').onclick = async () => {
  if (!join || !navigator.clipboard) return;
  try {
    await navigator.clipboard.writeText(join);
    show('copied');
  } catch {
    // Leave command visible for manual copy.
  }
};
$('new-room').onsubmit = async (event) => {
  event.preventDefault();
  const name = $('name').value.trim();
  if (!/^[a-zA-Z0-9_-]{1,64}$/.test(name)) {
    show('badName');
    return;
  }
  await run(async () => {
    await call('create', { room: name, e2ee: $('room-e2ee').checked });
    await load(name);
  });
  if (!notice) $('message').focus();
};
$('compose').onsubmit = async (event) => {
  event.preventDefault();
  const text = $('message').value.trim();
  if (!text || text.includes('\0') || encoder.encode(text).length > 8192) {
    show('badMessage');
    return;
  }
  if (!pending || pending.text !== text) pending = { room, text, id: crypto.randomUUID() };
  await run(async () => {
    await call('send', pending);
    pending = undefined;
    drafts.delete(room);
    $('message').value = '';
    forceScrollBottom = true;
    await readMessages();
  });
  $('message').focus();
};
$('reload').onclick = () =>
  run(() => readMessages(items.some((entry) => entry.e2ee && entry.decrypted === false)));
$('more').onclick = () => run(() => readMessages(false));
$('sync-keys').onclick = () =>
  run(async () => {
    await call('sync_keys', { room });
    await readMessages(true);
    show('synced');
  });
$('invite').onclick = () => {
  dialogRestoreFocus = true;
  dialog.showModal();
};
dialog.addEventListener('close', () => {
  if (dialogRestoreFocus) $('invite').focus();
});
$('cancel').onclick = () => {
  dialogRestoreFocus = true;
  dialog.close();
};
$('invite-form').onsubmit = async (event) => {
  event.preventDefault();
  dialogRestoreFocus = false;
  dialog.close();
  const peer = $('peer').value;
  await run(async () => {
    await call('invite', { room, peer });
    join = `horon-network --as ${peer} join ${room}`;
    show('invited');
  });
  if (!$('copy-invite').hidden) $('copy-invite').focus();
  else $('invite').focus();
};
render();
run(() => load());
