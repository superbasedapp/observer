import{c as x,r as p,j as r,b as j,d as c}from"./staff-Bt6mPk2k.js";/**
 * @license lucide-react v0.469.0 - ISC
 *
 * This source code is licensed under the ISC license.
 * See the LICENSE file in the root directory of this source tree.
 */const E=x("Check",[["path",{d:"M20 6 9 17l-5-5",key:"1gmf2c"}]]);/**
 * @license lucide-react v0.469.0 - ISC
 *
 * This source code is licensed under the ISC license.
 * See the LICENSE file in the root directory of this source tree.
 */const I=x("ChevronRight",[["path",{d:"m9 18 6-6-6-6",key:"mthhwq"}]]);/**
 * @license lucide-react v0.469.0 - ISC
 *
 * This source code is licensed under the ISC license.
 * See the LICENSE file in the root directory of this source tree.
 */const _=x("Copy",[["rect",{width:"14",height:"14",x:"8",y:"8",rx:"2",ry:"2",key:"17jyea"}],["path",{d:"M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2",key:"zix9uf"}]]),b="sb.disclosure.";function C(o,n,t){if(!o||!n)return t;try{const e=o.getItem(b+n);return e==="1"?!0:e==="0"?!1:t}catch{return t}}function S(o,n,t){if(!(!o||!n))try{o.setItem(b+n,t?"1":"0")}catch{}}function v(){try{return typeof window<"u"?window.localStorage:null}catch{return null}}function D({children:o,summary:n="Learn more",defaultOpen:t=!1,persistKey:e,className:i}){const[s,u]=p.useState(()=>e?C(v(),e,t):t),a=p.useId(),l=()=>{const d=!s;u(d),e&&S(v(),e,d)};return r.jsxs("div",{className:i,children:[r.jsxs("button",{type:"button","aria-expanded":s,"aria-controls":a,onClick:l,className:"inline-flex items-center gap-1 rounded-1 text-[11.5px] font-medium text-fg-3 hover:text-fg-1 focus:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-ring)]",children:[r.jsx(j,{icon:I,size:12,className:c("shrink-0 transition-transform duration-150 motion-reduce:transition-none",s&&"rotate-90")}),n]}),r.jsx("div",{id:a,hidden:!s,className:"mt-1.5 max-w-prose border-l-2 border-line-2 pl-3 text-[12px] leading-relaxed text-fg-2",children:s&&o})]})}const N={sm:"text-[11px]",md:"text-[11.5px]"};let g=!1;function R({head:o,children:n,minWidth:t,maxHeight:e,stickyHead:i,size:s="md",fit:u,zebra:a,padded:l,className:d,tableClassName:m}){var h,f;const y=i&&e!==void 0,w=(f=(h=globalThis.process)==null?void 0:h.env)==null?void 0:f.NODE_ENV;return i&&e===void 0&&!g&&w!=="production"&&(g=!0,console.warn("Table: stickyHead has no effect without maxHeight")),r.jsx("div",{className:c("overflow-x-auto",e!==void 0&&"overflow-y-auto",d),style:e!==void 0?{maxHeight:e}:void 0,children:r.jsxs("table",{className:c("border-collapse text-left",u?"w-auto":"w-full",N[s],m),style:t!==void 0?{minWidth:t}:void 0,children:[o!==void 0&&r.jsx("thead",{className:c("text-[10px] uppercase tracking-[0.06em] text-fg-3 [&_th]:border-b [&_th]:border-line-2",y&&"sticky top-0 z-[1] bg-bg-2",l&&"[&_th]:px-cell [&_th]:py-head"),children:o}),r.jsx("tbody",{className:c("[&>tr]:transition-colors [&>tr:hover]:bg-bg-3",a&&"[&>tr:nth-child(even)]:bg-bg-3/50",l&&"[&>tr>td]:px-cell [&>tr>td]:py-row"),children:n})]})})}export{I as C,D as I,R as T,E as a,_ as b};
