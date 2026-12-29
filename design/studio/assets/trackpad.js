// Both phone previews use the same 1600 × 1000 sample. The camera and the
// simulated remote pointer have independent positions on that image.
function trackpad(surface, image, pointer, {alignTop, onLayout, onZoom}) {
  const fingers = new Map();
  const clamp = (v,lo,hi) => Math.max(lo,Math.min(v,hi));
  let fill=false, zoom=1, cx=.5, cy=.5, x=.5, y=.5, control=false;
  let w=0, h=0, width=0, height=0, left=0, top=0;
  let gesture, feedback, pinch, wheel;
  const cropped=()=>fill || zoom>1;
  function layout(follow=false) {
    if(!w || !h)return;
    width=(fill?Math.max:Math.min)(w,h*1.6)*zoom;
    height=width/1.6;
    left=w/2-cx*width;
    top=h/2-cy*height;
    if(follow){
      const m=Math.min(h/5,44);
      left=clamp(left,m-x*width,w-m-x*width);
      top=clamp(top,m-y*height,h-m-y*height);
    }
    left=width<=w?(w-width)/2:clamp(left,w-width,0);
    top=height<=h ? (alignTop?.() ? 0 : (h-height)/2) : clamp(top,h-height,0);
    cx=width<=w ? .5 : (w/2-left)/width;
    cy=height<=h ? .5 : (h/2-top)/height;
    const px=left+x*width,py=top+y*height;
    image.style.transform=`translate3d(${left}px,${top}px,0) scale(${width/1600})`;
    pointer.hidden=!control || px<0 || px>w || py<0 || py>h;
    pointer.style.transform=`translate3d(${px}px,${py}px,0)`;
    onLayout?.({w,h,px,bottom:top+height,visible:!pointer.hidden});
  }
  function measure(){
    wheel=null;
    w=surface.clientWidth;
    h=surface.clientHeight;
    layout();
  }
  function signal(kind){
    clearTimeout(feedback);
    pointer.dataset.feedback=kind;
    feedback=setTimeout(()=>delete pointer.dataset.feedback,kind==='locate'?400:130);
  }
  function locate(){
    // In portrait the desk can occupy only the top of the touchpad.
    x=((Math.max(left,0)+Math.min(left+width,w))/2-left)/width;
    y=((Math.max(top,0)+Math.min(top+height,h))/2-top)/height;
    layout();
    signal('locate');
  }
  // Keep the original anchor while the growing image still has side margins.
  function anchor(p){
    return {x:(p.x-left)/width,y:(p.y-top)/height,zoom,gap:p.gap};
  }
  function magnify(origin,to,value) {
    const next=clamp(value,1,5), ratio=next/zoom;
    const before=cropped();
    cx=origin.x+(w/2-to.x)/(width*ratio);
    cy=origin.y+(h/2-to.y)/(height*ratio);
    zoom=next;
    if(before!==cropped())onZoom(cropped());
    layout();
  }
  function pair(){
    const [a,b]=fingers.values();
    return {x:(a.x+b.x)/2,y:(a.y+b.y)/2,gap:Math.hypot(a.x-b.x,a.y-b.y)};
  }
  const position=e=>({x:e.offsetX,y:e.offsetY});
  surface.onwheel=e=>{
    e.preventDefault();
    const p=position(e);
    if(!wheel || e.timeStamp-wheel.time>200 || p.x!==wheel.x || p.y!==wheel.y){
      wheel={...p,origin:anchor(p)};
    }
    wheel.time=e.timeStamp;
    magnify(wheel.origin,p,zoom*2**(-e.deltaY*(e.deltaMode?16:1)/240));
  };
  surface.onpointerdown=e=>{
    if(e.button!==0 || fingers.size===2)return;
    surface.setPointerCapture(e.pointerId);
    wheel=null;
    fingers.set(e.pointerId,position(e));
    gesture=fingers.size===1?'tap':'pinch';
    if(gesture==='pinch')pinch=anchor(pair());
  };
  surface.onpointermove=e=>{
    const prev=fingers.get(e.pointerId);
    if(!prev)return;
    const p=position(e);
    if(gesture==='pinch'){
      if(fingers.size<2)return; // Lifting the other finger cannot become a drag.
      fingers.set(e.pointerId,p);
      const b=pair();
      if(pinch.gap>0)magnify(pinch,b,pinch.zoom*b.gap/pinch.gap);
      return;
    }
    const dx=p.x-prev.x,dy=p.y-prev.y;
    if(gesture==='tap' && Math.hypot(dx,dy)<4)return;
    gesture='drag';
    fingers.set(e.pointerId,p);
    if(control){
      if(pointer.hidden)locate();
      x=clamp(x+dx/width,0,1);
      y=clamp(y+dy/height,0,1);
    }else{
      cx-=dx/width;
      cy-=dy/height;
    }
    layout(control);
  };
  surface.onpointerup=e=>{
    if(!fingers.delete(e.pointerId) || !control || gesture!=='tap')return;
    if(pointer.hidden)locate();
    else signal('click');
  };
  surface.onpointercancel=surface.onlostpointercapture=e=>fingers.delete(e.pointerId);
  new ResizeObserver(measure).observe(surface);
  return {
    measure, cropped,
    control(active){
      fingers.clear();
      clearTimeout(feedback);
      delete pointer.dataset.feedback;
      control=active;
      pointer.hidden=!active;
      measure();
    },
    reset(){
      fill=false;
      zoom=1;
      cx=cy=x=y=.5;
      onZoom(false);
      measure();
    },
    toggle(){
      wheel=null;
      fill=!cropped();
      zoom=1;
      cx=cy=.5;
      onZoom(fill);
      layout();
    }
  };
}
