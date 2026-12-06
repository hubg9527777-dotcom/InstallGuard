'use strict';
chrome.tabs.query({active:true,currentWindow:true}, tabs => {
  const msg=document.getElementById('msg'), go=document.getElementById('go');
  try {
    const u=new URL(tabs[0].url);
    const official=['chromewebstore.google.com','chrome.google.com','microsoftedge.microsoft.com'];
    const routes={
      'chromewebstore.google.com': /^\/detail\/(?:[^/]+\/)?[a-p]{32}\/?$/,
      'chrome.google.com': /^\/webstore\/detail\/(?:[^/]+\/)?[a-p]{32}\/?$/,
      'microsoftedge.microsoft.com': /^\/addons\/detail\/(?:[^/]+\/)?[a-p]{32}\/?$/
    };
    if(u.protocol!=='https:' || !official.includes(u.hostname) || u.username || u.password || u.port || !routes[u.hostname].test(u.pathname)) throw Error();
    u.hash=''; u.search='';
    msg.textContent='已识别当前扩展商店页面。点击下方按钮申请临时授权。';
    go.href='installguard:store/'+encodeURIComponent(u.href);go.hidden=false;
  } catch(e) {msg.textContent='请先打开官方扩展商店的某个扩展详情页，再点此助手。';}
});
