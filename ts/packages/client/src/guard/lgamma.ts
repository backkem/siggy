/*
 * ====================================================
 * Copyright (C) 1993 by Sun Microsystems, Inc. All rights reserved.
 *
 * Developed at SunPro, a Sun Microsystems, Inc. business.
 * Permission to use, copy, modify, and distribute this
 * software is freely granted, provided that this notice
 * is preserved.
 * ====================================================
 */

/**
 * Natural logarithm of the Gamma function for positive arguments.
 *
 * A line-by-line port of FreeBSD's `e_lgamma_r.c` (Sun Microsystems, 1993),
 * as used by the Rust `libm` crate that `siggy-guard` depends on. Keeping the
 * same algorithm and constants makes the guard scores match the Rust reference
 * to the last bit on IEEE double hardware where the engine's `Math.log` is
 * fdlibm's, as V8's is; ECMAScript does not require that.
 *
 * @module
 */

const TC = 1.46163214496836224576e0;
const TF = -1.21486290535849611461e-1;
const TT = -3.63867699703950536541e-18;
const A0 = 7.72156649015328655494e-2;
const A1 = 3.22467033424113591611e-1;
const A2 = 6.73523010531292681824e-2;
const A3 = 2.05808084325167332806e-2;
const A4 = 7.38555086081402883957e-3;
const A5 = 2.89051383673415629091e-3;
const A6 = 1.19270763183362067845e-3;
const A7 = 5.10069792153511336608e-4;
const A8 = 2.20862790713908385557e-4;
const A9 = 1.08011567247583939954e-4;
const A10 = 2.52144565451257326939e-5;
const A11 = 4.48640949618915160150e-5;
const T0 = 4.83836122723810047042e-1;
const T1 = -1.47587722994593911752e-1;
const T2 = 6.46249402391333854778e-2;
const T3 = -3.27885410759859649565e-2;
const T4 = 1.79706750811820387126e-2;
const T5 = -1.03142241298341437450e-2;
const T6 = 6.10053870246291332635e-3;
const T7 = -3.68452016781138256760e-3;
const T8 = 2.25964780900612472250e-3;
const T9 = -1.40346469989232843813e-3;
const T10 = 8.81081882437654011382e-4;
const T11 = -5.38595305356740546715e-4;
const T12 = 3.15632070903625950361e-4;
const T13 = -3.12754168375120860518e-4;
const T14 = 3.35529192635519073543e-4;
const U0 = -7.72156649015328655494e-2;
const U1 = 6.32827064025093366517e-1;
const U2 = 1.45492250137234768737e0;
const U3 = 9.77717527963372745603e-1;
const U4 = 2.28963728064692451092e-1;
const U5 = 1.33810918536787660377e-2;
const V1 = 2.45597793713041134822e0;
const V2 = 2.12848976379893395361e0;
const V3 = 7.69285150456672783825e-1;
const V4 = 1.04222645593369134254e-1;
const V5 = 3.21709242282423911810e-3;
const S0 = -7.72156649015328655494e-2;
const S1 = 2.14982415960608852501e-1;
const S2 = 3.25778796408930981787e-1;
const S3 = 1.46350472652464452805e-1;
const S4 = 2.66422703033638609560e-2;
const S5 = 1.84028451407337715652e-3;
const S6 = 3.19475326584100867617e-5;
const R1 = 1.39200533467621045958e0;
const R2 = 7.21935547567138069525e-1;
const R3 = 1.71933865632803078993e-1;
const R4 = 1.86459191715652901344e-2;
const R5 = 7.77942496381893596434e-4;
const R6 = 7.32668430744625636189e-6;
const W0 = 4.18938533204672725052e-1;
const W1 = 8.33333333333329678849e-2;
const W2 = -2.77777777728775536470e-3;
const W3 = 7.93650558643019558500e-4;
const W4 = -5.95187557450339963135e-4;
const W5 = 8.36339918996282139126e-4;
const W6 = -1.63092934096575273989e-3;

const view = new DataView(new ArrayBuffer(8));

/**
 * `ln Γ(x)` for `x > 0`. Throws a `RangeError` for other inputs, which the
 * conformance test never produces.
 */
export function lgamma(x: number): number {
  if (!(x > 0) || !Number.isFinite(x)) throw new RangeError("lgamma: argument must be positive and finite");
  view.setFloat64(0, x);
  const ix = view.getUint32(0) & 0x7fffffff;
  const lx = view.getUint32(4);

  if (ix < (0x3ff - 70) << 20) {
    // |x| < 2^-70
    return -Math.log(x);
  }

  let r: number;
  // purge off 1 and 2
  if ((ix === 0x3ff00000 || ix === 0x40000000) && lx === 0) {
    r = 0;
  } else if (ix < 0x40000000) {
    // x < 2.0
    let y: number;
    let i: number;
    if (ix <= 0x3feccccc) {
      // lgamma(x) = lgamma(x+1) - log(x)
      r = -Math.log(x);
      if (ix >= 0x3fe76944) {
        y = 1.0 - x;
        i = 0;
      } else if (ix >= 0x3fcda661) {
        y = x - (TC - 1.0);
        i = 1;
      } else {
        y = x;
        i = 2;
      }
    } else {
      r = 0;
      if (ix >= 0x3ffbb4c3) {
        y = 2.0 - x;
        i = 0;
      } else if (ix >= 0x3ff3b4c4) {
        y = x - TC;
        i = 1;
      } else {
        y = x - 1.0;
        i = 2;
      }
    }
    if (i === 0) {
      const z = y * y;
      const p1 = A0 + z * (A2 + z * (A4 + z * (A6 + z * (A8 + z * A10))));
      const p2 = z * (A1 + z * (A3 + z * (A5 + z * (A7 + z * (A9 + z * A11)))));
      const p = y * p1 + p2;
      r += p - 0.5 * y;
    } else if (i === 1) {
      const z = y * y;
      const w = z * y;
      const p1 = T0 + w * (T3 + w * (T6 + w * (T9 + w * T12)));
      const p2 = T1 + w * (T4 + w * (T7 + w * (T10 + w * T13)));
      const p3 = T2 + w * (T5 + w * (T8 + w * (T11 + w * T14)));
      const p = z * p1 - (TT - w * (p2 + y * p3));
      r += TF + p;
    } else {
      const p1 = y * (U0 + y * (U1 + y * (U2 + y * (U3 + y * (U4 + y * U5)))));
      const p2 = 1.0 + y * (V1 + y * (V2 + y * (V3 + y * (V4 + y * V5))));
      r += -0.5 * y + p1 / p2;
    }
  } else if (ix < 0x40200000) {
    // x < 8.0
    const i = Math.trunc(x);
    const y = x - i;
    const p = y * (S0 + y * (S1 + y * (S2 + y * (S3 + y * (S4 + y * (S5 + y * S6))))));
    const q = 1.0 + y * (R1 + y * (R2 + y * (R3 + y * (R4 + y * (R5 + y * R6)))));
    r = 0.5 * y + p / q;
    let z = 1.0; // lgamma(1+s) = log(s) + lgamma(s)
    if (i >= 7) z *= y + 6.0;
    if (i >= 6) z *= y + 5.0;
    if (i >= 5) z *= y + 4.0;
    if (i >= 4) z *= y + 3.0;
    if (i >= 3) {
      z *= y + 2.0;
      r += Math.log(z);
    }
  } else if (ix < 0x43900000) {
    // 8.0 <= x < 2^58
    const t = Math.log(x);
    const z = 1.0 / x;
    const y = z * z;
    const w = W0 + z * (W1 + y * (W2 + y * (W3 + y * (W4 + y * (W5 + y * W6)))));
    r = (x - 0.5) * (t - 1.0) + w;
  } else {
    // 2^58 <= x
    r = x * (Math.log(x) - 1.0);
  }
  return r;
}
