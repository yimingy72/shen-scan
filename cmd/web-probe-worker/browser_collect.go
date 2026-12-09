package main

import (
	"encoding/json"
	"fmt"

	"scanplatform/webprobe/browserfp"
)

// Each plan is data, never executable expressions. Access is bracket traversal
// and own-property checks, matching the historical JS and DOM drivers.
func browserCollector(plan browserfp.Plan) (string, error) {
	raw, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`() => {
 const plan=%s, output={js:{},dom:{}};
 const own=Object.prototype.hasOwnProperty, limit=4096, maxBytes=1048576, maxPerSelector=128, maxNodes=8192;
 let bytes=0,nodes=0;
 const error=e=>String(e&&e.message||e).slice(0,256);
 function value(v,present=true) {
  if(!present)return {exists:false,type:'undefined'};
  const type=v===null?'null':typeof v;
  const result={exists:true,type};
  if(type==='object'||type==='function'||type==='symbol')return result;
  const text=String(v);
  if(bytes>=maxBytes){result.truncated=true;result.error='value budget exceeded';result.value='';return result;}
  const clipped=text.length>limit?text.slice(0,limit):text;
  if(bytes+clipped.length>maxBytes){result.truncated=true;result.error='value budget exceeded';result.value=clipped.slice(0,Math.max(0,maxBytes-bytes));}
  else result.value=clipped;
  bytes+=result.value.length;
  return result;
 }
 function property(object,key,dom=false) {
  if(object===null||(typeof object!=='object'&&typeof object!=='function')||!own.call(object,key))return value(undefined,false);
  const v=object[key];
  return value(v,!(dom&&v===undefined));
 }
 for(const path of plan.js) {
  try {
   let current=window,found=true;
   for(const part of path.parts) {
    if(current===null||(typeof current!=='object'&&typeof current!=='function')||!own.call(current,part)){found=false;break;}
    current=current[part];
   }
   output.js[path.key]=value(current,found);
  }catch(_){output.js[path.key]={exists:false,type:'undefined'};}
 }
 for(const selector of plan.dom) {
  const observation={nodes:[]};output.dom[selector.selector]=observation;
  try {
   const existsOnly=!selector.text&&(!selector.attributes||selector.attributes.length===0)&&(!selector.properties||selector.properties.length===0);
   if(existsOnly){
    if(document.querySelector(selector.selector)!==null){
     observation.nodes.push({text:{exists:false,type:'undefined'},attributes:{},properties:{}});
    }
    continue;
   }
   const found=document.querySelectorAll(selector.selector);
   const count=Math.min(found.length,maxPerSelector,Math.max(0,maxNodes-nodes));
   if(found.length>0&&count===0&&nodes>=maxNodes) {observation.truncated=true;observation.error='DOM node budget exceeded';}
   for(let i=0;i<count;i++) {
    nodes++;const node=found[i],ob={text:{exists:false,type:'undefined'},attributes:{},properties:{}};
    if(selector.text)try{const text=(node.innerText||'').trim();ob.text=value(text,text.length>0);}catch(_){ob.text={exists:false,type:'undefined'};}
    for(const key of selector.attributes||[])try{ob.attributes[key]=value(node.getAttribute(key),node.hasAttribute(key));}catch(_){ob.attributes[key]={exists:false,type:'undefined'};}
    for(const key of selector.properties||[])try{ob.properties[key]=property(node,key,true);}catch(_){ob.properties[key]={exists:false,type:'undefined'};}
    observation.nodes.push(ob);
   }
  }catch(e){observation.error=error(e);if(e&&(e.name==='SyntaxError'||String(e.message||e).includes('not a valid selector')))observation.invalid_selector=true;}
 }
 return output;
}`, string(raw)), nil
}
