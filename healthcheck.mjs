import http from 'node:http';
const options={host:'127.0.0.1',port:Number(process.env.PATCHPLAN_PROBE_PORT||3000),path:'/healthz',signal:AbortSignal.timeout(3000)};
http.get(options,res=>{res.resume();process.exitCode=res.statusCode===204?0:1;})
 .on('error',()=>{process.exitCode=1;});
