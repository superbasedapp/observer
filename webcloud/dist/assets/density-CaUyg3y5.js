import{c as i}from"./index-q0olfBsg.js";/**
 * @license lucide-react v0.469.0 - ISC
 *
 * This source code is licensed under the ISC license.
 * See the LICENSE file in the root directory of this source tree.
 */const a=i("Rows3",[["rect",{width:"18",height:"18",x:"3",y:"3",rx:"2",key:"afitv7"}],["path",{d:"M21 9H3",key:"1338ky"}],["path",{d:"M21 15H3",key:"9uk58r"}]]);/**
 * @license lucide-react v0.469.0 - ISC
 *
 * This source code is licensed under the ISC license.
 * See the LICENSE file in the root directory of this source tree.
 */const s=i("Rows4",[["rect",{width:"18",height:"18",x:"3",y:"3",rx:"2",key:"afitv7"}],["path",{d:"M21 7.5H3",key:"1hm9pq"}],["path",{d:"M21 12H3",key:"2avoz0"}],["path",{d:"M21 16.5H3",key:"n7jzkj"}]]),n=[{mode:"comfortable",label:"Comfortable",icon:a,description:"Roomier rows and panels. The default."},{mode:"compact",label:"Compact",icon:s,description:"Tighter rows, panels and page gaps, so more fits on screen."}];n.map(e=>e.mode);const r="comfortable";function c(e){if(typeof e!="string")return null;const t=n.find(o=>o.mode===e);return t?t.mode:null}function u(e){return n.find(t=>t.mode===e)??n[0]}const f={webcloud:"sb_density"};function m(e,t){try{return c(e==null?void 0:e.getItem(t))??r}catch{return r}}function p(e,t,o){try{return e?(e.setItem(t,o),!0):!1}catch{return!1}}function y(e,t){e&&(e.documentElement.dataset.density=t)}export{f as D,y as a,u as d,m as r,p as w};
