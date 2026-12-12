'use strict';
const $ = id => document.getElementById(id);
let active = false, initialized = false, polling = false, dirty = false, logSignature = '', lastConfig = null;
let actionPending = false;
const stateLabels = {starting:'正在启动',pending:'等待检查',online:'连接正常',offline:'尚未认证',error:'连接异常',captcha:'需要图形验证码',mismatch:'在线账号不一致',unconfigured:'等待配置'};
function showNotice(message) { $('notice').textContent = message; $('notice').hidden = !message; }
function timeLabel(value) {
 if (!value) return '—';
 const d = new Date(value);
 return d.toLocaleString('zh-CN',{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});
}
function showLogin() {
 active = false; initialized = false; dirty = false;
 $('login-view').hidden = false; $('dashboard').hidden = true;
 $('campus-password').value = ''; $('admin-password').value = '';
}
async function api(path, method = 'GET', body) {
 const response = await fetch('/api/' + path, {
  method, credentials:'same-origin', cache:'no-store',
  headers:{'Content-Type':'application/json','X-Domnet-Request':'1'},
  body: body === undefined ? undefined : JSON.stringify(body),
  signal: AbortSignal.timeout(12000)
 });
 const data = await response.json();
 if (!response.ok) {
  if (response.status === 401 && path !== 'login') showLogin();
  throw new Error(data.error || '请求失败，请稍后重试');
 }
 return data;
}
function fillSettings(c) {
 lastConfig = c;
 $('username').value = c.username;
 $('campus-password').value = '';
 $('interface').value = c.interface;
 $('source-ip').value = c.source_ip;
 $('probe-interval').value = c.probe_interval;
 $('request-timeout').value = c.request_timeout;
 $('login-cooldown').value = c.login_cooldown;
 $('auto-auth').checked = c.auto_auth;
 $('password-hint').textContent = c.password_set ? '留空保留现有密码' : '首次配置需填写';
 $('campus-password').placeholder = c.password_set ? '已保存 · 密码不回显' : '输入校园网密码';
 $('campus-password').required = !c.password_set;
 dirty = false;
}
function renderStatus(data) {
 const s = data.status, c = data.config;
 $('status-title').textContent = stateLabels[s.state] || '状态未知';
 $('status-message').textContent = s.busy ? '正在检查或认证，请稍候…' : s.message;
 $('status-symbol').textContent = s.online ? '✓' : (['error','captcha','mismatch'].includes(s.state) ? '!' : '↔');
 $('status-symbol').parentElement.className = 'status-main ' + (s.online ? 'online' : (['error','captcha','mismatch'].includes(s.state) ? 'error' : ''));
 $('interface-value').textContent = c.interface;
 $('ip-value').textContent = data.interface_ips.join(', ') || '未获取 IPv4 地址';
 $('session-user').textContent = s.session.online ? s.session.username : '—';
 $('last-check').textContent = timeLabel(s.last_check);
 $('last-auth').textContent = timeLabel(s.last_auth);
 $('last-success').textContent = timeLabel(s.last_success);
 $('next-check').textContent = s.busy ? '进行中' : timeLabel(s.next_check);
 $('auto-badge').textContent = c.auto_auth ? '自动认证已开启' : '自动认证已暂停';
 $('auto-badge').className = c.auto_auth ? 'badge' : 'badge neutral';
 $('config-source').textContent = c.source === 'web' ? 'WebUI 覆盖' : '环境变量';
 for (const button of document.querySelectorAll('.action')) button.disabled = s.busy || actionPending;
 $('refresh-label').textContent = '刚刚同步';
 showNotice(s.storage_error || '');
 if (!initialized) { fillSettings(c); initialized = true; }
}
function renderLogs(events) {
 const signature = JSON.stringify(events);
 if (signature === logSignature) return;
 logSignature = signature;
 $('logs').replaceChildren(); $('log-count').textContent = `${events.length} / 200 条`;
 if (!events.length) {
  const p = document.createElement('p'); p.className = 'empty-state';p.textContent = '暂无事件，首次检查后会在这里显示。';$('logs').append(p);return;
 }
 for (const event of events) {
  const row = document.createElement('div'); row.className = 'log-item ' + (event.level === 'warn' ? 'warn' : 'info');
  const dot = document.createElement('div'); dot.className = 'log-dot';dot.setAttribute('aria-hidden','true');
  const content = document.createElement('div');
  const time = document.createElement('p');time.className = 'log-time';time.textContent = timeLabel(event.time);
  const message = document.createElement('p');message.className = 'log-message';message.textContent = event.message;
  content.append(time,message);row.append(dot,content);$('logs').append(row);
 }
}
async function refresh() {
 if (polling) return;
 polling = true;
 try {
  const data = await api('status');
  active = true;$('login-view').hidden = true;$('dashboard').hidden = false;
  renderStatus(data);
  renderLogs(await api('logs'));
 } catch (error) {
  if (active) { $('refresh-label').textContent = '同步中断';showNotice('无法更新状态：' + error.message + '。显示的是上次结果。'); }
 } finally { polling = false; }
}
$('login-form').addEventListener('submit',async event => {
 event.preventDefault();const button = event.submitter;button.disabled = true;$('login-error').textContent = '';
 try {await api('login','POST',{password:$('admin-password').value});$('admin-password').value = '';await refresh();}
 catch(error) {$('login-error').textContent = error.message;}
 finally {button.disabled = false;}
});
$('logout').addEventListener('click',async () => {
 try {await api('logout','POST');showLogin();}catch(error){showNotice(error.message);}
});
$('settings-form').addEventListener('input',() => {
 dirty = true;
 $('campus-password').required = !lastConfig?.password_set || $('username').value.trim() !== lastConfig.username;
});
$('settings-form').addEventListener('submit',async event => {
 event.preventDefault();$('save').disabled = true;
 const message = $('settings-message');message.textContent = '';message.className = 'form-message';
 const value = {
  username:$('username').value.trim(), password:$('campus-password').value,
  interface:$('interface').value.trim(), source_ip:$('source-ip').value.trim(),
  probe_interval:Number($('probe-interval').value), request_timeout:Number($('request-timeout').value),
  login_cooldown:Number($('login-cooldown').value), auto_auth:$('auto-auth').checked
 };
 try {const c = await api('config','PUT',value);fillSettings(c);message.textContent = '已保存。配置立即生效，重启后继续使用。';await refresh();}
 catch(error) {message.textContent = error.message;message.classList.add('error');}
 finally {$('save').disabled = false;}
});
async function action(path) {
 actionPending = true;for(const b of document.querySelectorAll('.action'))b.disabled = true;
 try {await api(path,'POST');showNotice('操作已排队，状态会自动更新。');setTimeout(refresh,800);}
 catch(error){showNotice(error.message);}
 finally {actionPending = false;setTimeout(refresh,1600);}
}
$('check').addEventListener('click',()=>action('check'));
$('authenticate').addEventListener('click',()=>action('authenticate'));
$('reset').addEventListener('click',()=>$('reset-dialog').showModal());
$('cancel-reset').addEventListener('click',()=>$('reset-dialog').close());
$('confirm-reset').addEventListener('click',async () => {
 $('confirm-reset').disabled = true;
 try {const c = await api('config','DELETE');fillSettings(c);$('settings-message').textContent = '已恢复本次启动时的环境变量配置。';$('settings-message').className='form-message';$('reset-dialog').close();await refresh();}
 catch(error){$('reset-dialog').close();showNotice(error.message);}
 finally {$('confirm-reset').disabled = false;}
});
window.addEventListener('beforeunload',event=>{if(dirty){event.preventDefault();event.returnValue='';}});
setInterval(()=>{if(active && !document.hidden)refresh();},5000);
document.addEventListener('visibilitychange',()=>{if(active && !document.hidden)refresh();});
refresh();
