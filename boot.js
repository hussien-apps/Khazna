/* Boot watchdog — independent of the main script. If the app has not
   rendered within 8s (stuck service worker/cache, script error, slow
   network), show recovery instead of an endless splash. Recovery never
   touches the encrypted vault or biometric material in localStorage. */
window.__khaznaBooted=false;
setTimeout(function(){
  if(window.__khaznaBooted)return;
  var app=document.getElementById("app");if(!app)return;
  app.innerHTML="<div class='card'><h2>الفتح تأخر — اختر الإصلاح</h2>"+
   "<p class='muted'>خزنتك المشفرة سليمة على الجهاز وفي السحابة. جرّب بالترتيب:</p>"+
   "<button class='btn block' id='wdReload'>إعادة تحميل</button>"+
   "<button class='btn ghost block' id='wdFixSession'>إصلاح الدخول (يمسح جلسة الدخول فقط)</button>"+
   "<button class='btn ghost block' id='wdFixSw'>إصلاح التحديث (يمسح كاش التطبيق فقط، لا بياناتك)</button></div>";
  document.getElementById("wdReload").onclick=function(){location.reload()};
  document.getElementById("wdFixSession").onclick=function(){
    try{localStorage.removeItem("khazna-session")}catch(e){}
    location.reload();};
  document.getElementById("wdFixSw").onclick=function(){
    var done=function(){location.reload()};
    try{
      var jobs=[];
      if("serviceWorker" in navigator)
        jobs.push(navigator.serviceWorker.getRegistrations().then(function(rs){
          return Promise.all(rs.map(function(r){return r.unregister()}))}));
      if(window.caches)
        jobs.push(caches.keys().then(function(ks){
          return Promise.all(ks.map(function(k){return caches.delete(k)}))}));
      Promise.allSettled(jobs).then(done);
    }catch(e){done()}
  };
},8000);
