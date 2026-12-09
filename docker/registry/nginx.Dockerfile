FROM defectdojo/defectdojo-nginx:3.5.102@sha256:bd86ed19ac6dc610b514a32edf085f64a5149242d3756c0fc8807b9580fd1694
COPY --chmod=0555 ui/brand /usr/share/nginx/html/static/afm
