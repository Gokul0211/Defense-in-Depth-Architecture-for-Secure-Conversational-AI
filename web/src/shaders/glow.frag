// Radial falloff for the protected core. Dark: additive light. Light: a soft painted halo (normal blending).
precision highp float;
varying vec2 vUv;
uniform float uIntensity;
uniform float uPulse;
uniform float uLight;
uniform vec3 uSignal;
void main() {
  float d = length(vUv - 0.5) * 2.0;
  float falloff = pow(max(1.0 - d, 0.0), 2.6);
  float core = pow(max(1.0 - d * 2.2, 0.0), 2.0);
  float a = (falloff * 0.55 + core * 0.9) * uIntensity * (1.0 + uPulse * 0.6);
  gl_FragColor = uLight > 0.5 ? vec4(uSignal, a * 0.3) : vec4(uSignal * a, a);
}
