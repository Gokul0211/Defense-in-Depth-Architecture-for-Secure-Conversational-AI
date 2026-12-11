precision highp float;
varying float vAlpha;
varying float vAttack;
varying float vFlare;
uniform vec3 uBone;     // benign dot colour: bone on dark, ink on light
uniform vec3 uSignal;
uniform float uOpacity;  // theme gain: ink dots on paper need more weight than bone dots on ink
void main() {
  vec2 c = gl_PointCoord - 0.5;
  float d = length(c);
  float soft = smoothstep(0.5, 0.0, d);
  vec3 col = mix(uBone * 0.8, uSignal, vAttack);
  col += uSignal * vFlare * 0.8;
  gl_FragColor = vec4(col, clamp(soft * vAlpha * uOpacity, 0.0, 1.0));
}
