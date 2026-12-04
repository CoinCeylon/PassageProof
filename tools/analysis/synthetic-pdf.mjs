// Reproducible minimal synthetic text PDF; never processes private input.
export function syntheticPdf(lines,{textSetup="",x=50,y=750,lineStep=-20}={}){
 const body=`BT ${textSetup} /F1 12 Tf ${x} ${y} Td `+lines.map((line,i)=>(i?`0 ${lineStep} Td `:"")+"("+line.replace(/[\\()]/g,"\\$&")+") Tj").join("\n")+" ET";
 const objects=["<< /Type /Catalog /Pages 2 0 R >>","<< /Type /Pages /Kids [3 0 R] /Count 1 >>","<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>","<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>","<< /Length "+Buffer.byteLength(body)+" >>\nstream\n"+body+"\nendstream"];
 let pdf="%PDF-1.4\n",offsets=[0];
 for(const [i,obj] of objects.entries()){offsets.push(Buffer.byteLength(pdf));pdf+=(i+1)+" 0 obj\n"+obj+"\nendobj\n";}
 const xref=Buffer.byteLength(pdf);
 pdf+="xref\n0 "+offsets.length+"\n0000000000 65535 f \n"+offsets.slice(1).map(x=>String(x).padStart(10,"0")+" 00000 n \n").join("")+"trailer\n<< /Size "+offsets.length+" /Root 1 0 R >>\nstartxref\n"+xref+"\n%%EOF\n";
 return Buffer.from(pdf);
}
