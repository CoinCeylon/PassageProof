import { readFileSync } from "node:fs";
import { getDocument, version, OPS } from "pdfjs-dist/legacy/build/pdf.mjs";
const MAX=10*1024*1024;
// Intentionally narrow: plain, unrotated, default black text only. Reject drawing,
// clipping, opacity, non-default rendering, images and complex transforms rather
// than treating text extraction as evidence of what was visibly rendered.
const plainOps=new Set([OPS.beginText,OPS.endText,OPS.dependency,OPS.setFont,OPS.moveText,OPS.setLeading,OPS.nextLine,OPS.showText,OPS.setCharSpacing,OPS.setWordSpacing]);
let task;
try {
  const bytes=readFileSync(0);
  if(bytes.length<8||bytes.length>MAX||bytes.subarray(0,5).toString()!=="%PDF-")throw Error("unsupported input");
  task=getDocument({data:new Uint8Array(bytes),stopAtErrors:true,isEvalSupported:false,disableFontFace:true,useSystemFonts:false,disableAutoFetch:true,disableStream:true,disableRange:true,verbosity:0});
  const pdf=await task.promise;
  if(pdf.numPages<1||pdf.numPages>20||await pdf.getAttachments()||await pdf.getJSActions())throw Error("unsupported document");
  const pages=[];let size=0;
  for(let n=1;n<=pdf.numPages;n++){
    const p=await pdf.getPage(n);
    if(await p.getJSActions()||(await p.getAnnotations()).length)throw Error("unsupported annotation");
    const operators=await p.getOperatorList();
    if(p.rotate!==0||operators.fnArray.length>20000||operators.fnArray.some(op=>!plainOps.has(op)))throw Error("unsupported rendering or layout");
    const content=await p.getTextContent({disableNormalization:true});
    const [left,bottom,right,top]=p.view;
    const occupied=[];
    let text="",lastY;
    for(const item of content.items){
      if(!("str" in item))continue;
      const [sx,skewY,skewX,sy,x,y]=item.transform;
      if(item.str.trim()){
        const box=[x,y-item.height*0.25,x+item.width,y+item.height];
        if(item.dir!=="ltr"||![sx,skewY,skewX,sy,x,y,item.width,item.height].every(Number.isFinite)||sx<=0||sy<=0||skewY!==0||skewX!==0||item.width<=0||item.height<6||box[0]<left||box[1]<bottom||box[2]>right||box[3]>top||occupied.length>=4000)throw Error("unsupported text geometry");
        if(occupied.some(b=>Math.min(b[2],box[2])-Math.max(b[0],box[0])>0.5&&Math.min(b[3],box[3])-Math.max(b[1],box[1])>0.5))throw Error("overlapping text");
        occupied.push(box);
      }
      if(text&&!text.endsWith("\n"))text+=lastY!==undefined&&Math.abs(y-lastY)>2?"\n":" ";
      text+=item.str;
      if(item.hasEOL)text+="\n";
      lastY=y;
    }
    size+=Array.from(text).length;if(size>100000)throw Error("text limit");
    pages.push(text);
  }
  process.stdout.write(JSON.stringify({version,pages}));
}catch{process.stdout.write(JSON.stringify({error:"Unsupported or unreliable PDF extraction"}));}
finally{if(task)await task.destroy();}
