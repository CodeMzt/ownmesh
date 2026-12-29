'use strict';

// Two small, deterministic textures. No frame loop or network resources.
function paintLandscape(dark) {
  const haze = document.getElementById('mist');
  const display = document.getElementById('hills');
  let seed = 802;
  const rand = () => ((seed = Math.imul(seed, 1664525) + 1013904223 | 0) >>> 0) / 4294967296;
  const values = Float32Array.from({length: 4096}, () => rand() - .5);
  const noise = x => {
    const i = Math.floor(x);
    const a = x - i;
    return values[i & 4095] * (1-a) + values[(i+1) & 4095] * a;
  };
  const ramp = (ctx, from, to, stops) => {
    const g = ctx.createLinearGradient(0,from,0,to);
    stops.forEach((color, i) => g.addColorStop(i/(stops.length-1),color));
    return g;
  };
  function landscape(canvas, backdrop) {
    const ctx = canvas.getContext('2d');
    const w=canvas.width,h=canvas.height;
    const sky=dark ? ['#193346','#5d8591','#c2cec4'] : ['#bbcfd1','#f3eade','#faf9e9'];
    ctx.fillStyle=ramp(ctx,0,h*.76,sky);
    ctx.fillRect(0,0,w,h);
    const sunX=w*.68, sunY=h*.33;
    const halo=ctx.createRadialGradient(sunX,sunY,0,sunX,sunY,.53*w);
    halo.addColorStop(0,dark?'#fff8e474':'#ffe9c9ef');
    halo.addColorStop(.34,dark?'#e7ded630':'#fff4e39f');
    halo.addColorStop(1,'#fff2dc00');
    ctx.fillStyle=halo;ctx.fillRect(0,0,w,h);
    if(!backdrop){
      ctx.beginPath();ctx.arc(sunX,sunY,.048*h,0,Math.PI*2);
      ctx.fillStyle=dark?'#fffcedef':'#fffdf4';ctx.fill();
    }
    const far=['#c1c1b7','#b1b8b0','#97a8a1','#779595','#537b80','#325863','#163943'];
    const night=['#6e8892','#596f7b','#456070','#324f5d','#1e3d4d','#13313e','#09202b'];
    const colors=dark?night:far;
    for(let i=0;i<colors.length;i++){
      const ridge=new Float32Array(w);
      const offset=i*31;
      for(let x=0;x<w;x++){
        const t=x/w;
        const slope=Math.abs(t-(.49+.19*Math.sin(i*2.8)));
        let y=.52+.093*i - slope*(.21+i*.054);
        for(let octave=0;octave<10;octave++) {
          y+=noise(372+offset+t*3.45*(1<<octave))*.14*.59**octave;
        }
        ridge[x]=y*h;
      }
      ctx.beginPath();ctx.moveTo(0,h);
      for(let x=0;x<w;x++) ctx.lineTo(x,ridge[x]);
      ctx.lineTo(w,h);ctx.closePath();
      const fog=dark?'#92afb4':'#f4f2e8';
      const fill=ramp(ctx,h*(.28+i*.088),h*(.73+i*.075),[colors[i],colors[i],fog]);
      ctx.fillStyle=fill;ctx.fill();
      if(!backdrop) {
        ctx.save();ctx.clip();
        const mist=ctx.createRadialGradient(w*.61,h*(.6+i*.073),0,w*.61,h*(.6+i*.073),.35*w);
        mist.addColorStop(0,dark?'#ccd8d077':'#fffcf3e0');
        mist.addColorStop(1,'#fffbe900');
        ctx.fillStyle=mist;ctx.fillRect(0,0,w,h);
        for(let x=2;x<w-2;x+=2){
          const tilt=(ridge[x+2]-ridge[x-2])/4;
          const m=tilt>0?'rgba(255,251,222,.062)':'rgba(8,37,45,.047)';
          ctx.beginPath();ctx.moveTo(x,ridge[x]);ctx.lineTo(x-13,ridge[x]+rand()*h*.23);ctx.strokeStyle=m;ctx.stroke();
        }
        ctx.restore();
      }
    }
    if (!backdrop) {
      const buffer=ctx.getImageData(0,0,w,h), rgb=buffer.data;
      for(let k=0;k<rgb.length;k+=4) {
        const delta=(rand()-.5)*7;
        rgb[k]+=delta;rgb[k+1]+=delta;rgb[k+2]+=delta;
      }
      ctx.putImageData(buffer,0,0);
    }
  }
  landscape(haze,true);
  landscape(display,false);
}
