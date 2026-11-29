"""Poses for the README banner, where the rider comes down Tuwaiq and rides the sword.

rig.py drives its joints from the terminal ride's own clock. Here the same body is driven by named
quantities instead, so the banner can set them frame by frame:

    phi    where the legs are in their stride, 0 to 1
    g      how far into the canter he is, 0 standing to 1 cantering
    amp    the length of the stride, under 1 for a shorter, collected canter down the trail
    r      how far the horse rears, 0 to 1
    wind   how hard the shemagh, the cloak, the mane and the tail are blown back
    lean   extra lean of the rider, forward positive (he sits back going downhill)
    stage  the sword: 0 sheathed, 2 drawn, 5 pointed ahead, 7 raised over his head
    toss   the horse throws its head up (1) and down (-1)
    paw    the near fore lifts and paws the ground
    slope  how steeply the ground falls away ahead of him, in degrees: the horse's body tips forward with it
           while its legs stay under it and its hooves land on the slope, and the rider keeps upright
"""
import math

from rig import (HIP, LC, LF, LFE, LG, LHC, LU, PF, Body, add, angle, clamp, gait_target, ik, lerp, mix, smooth, sub)

GROUND_X = -13.0
STAND = {"nh": (-82.0, 14.5), "fh": (-68.0, 14.5), "nf": (40.0, 14.5), "ff": (50.0, 14.5)}
REARED = {"nh": (-66.0, 14.5), "fh": (-57.0, 14.5)}
TUCKED = {"nf": (PF[0] + 44.0, PF[1] - 48.0), "ff": (PF[0] + 31.0, PF[1] - 60.0)}


def pose(phi, g=0.0, amp=1.0, r=0.0, wind=0.1, lean=0.0, nod=0.0, stage=0.0, wave=0.0, toss=0.0, paw=0.0, slope=0.0):
    fall = math.tan(math.radians(slope))

    def ground(x):
        return -fall * (x - GROUND_X)

    e = smooth(r)
    ef = smooth(clamp(r * 1.25))

    pitch_r, hip_r = 50.0 * e, (HIP[0] - 4.0 * e, HIP[1] - 14.0 * e)
    pitch_g = 4.5 * amp * math.cos(2 * math.pi * (phi - 0.10))
    hip_g = (HIP[0], 119.0 + 4.0 * amp * math.cos(2 * math.pi * (phi - 0.50)))
    body_r = Body(hip_r, pitch_r)
    hip = mix(hip_r, hip_g, g)
    body = Body((hip[0], hip[1] + 0.85 * ground(hip[0])), lerp(pitch_r, pitch_g, g) - 0.85 * slope)

    stand = dict(STAND)
    lift = smooth(clamp(paw))
    stand["nf"] = (STAND["nf"][0] + 10.0 * lift, STAND["nf"][1] + 26.0 * lift)
    legs = {}
    for leg in ("fh", "ff", "nh", "nf"):
        kind = leg[1]
        rest = mix(stand[leg], REARED[leg], e) if kind == "h" else body_r.w(mix(stand[leg], TUCKED[leg], ef))
        gt, _, v = gait_target(leg, phi, amp)
        contact = gait_target(leg, phi, 1.0)[1]
        target = mix(rest, gt, g)
        target = (target[0], target[1] + ground(target[0]))
        planted = 1.0 if kind == "h" else (1 - ef) * (1 - (lift if leg == "nf" else 0.0))
        planted_now = (1 - g) * planted + g * contact
        tb = body.b(target)
        if kind == "f":
            gamma = math.degrees(math.atan2(tb[0] - PF[0], PF[1] - tb[1]))
            alpha = clamp(-9.0 + 0.5 * gamma, -32.0, 52.0)
            top = body.w(PF)
            mid = body.w(add(PF, (LU * math.sin(math.radians(alpha)), -LU * math.cos(math.radians(alpha)))))
            joint, end = ik(mid, target, LF, LC, +1)
        else:
            gamma = math.degrees(math.atan2(tb[0] - HIP[0], HIP[1] - tb[1]))
            beta = clamp(30.0 + 0.5 * gamma, -8.0, 80.0)
            top = body.w(HIP)
            mid = body.w(add(HIP, (LFE * math.sin(math.radians(beta)), -LFE * math.cos(math.radians(beta)))))
            joint, end = ik(mid, target, LG, LHC, -1)
        bent = 0.85 * ef if kind == "f" else 0.0
        if leg == "nf":
            bent = max(bent, 0.9 * lift)
        flex = lerp(bent, math.sin(math.pi * clamp(v / 0.75)), g)
        free = angle(sub(end, joint)) + 90.0 - 58.0 * flex
        sole = lerp(free, -slope, clamp(planted_now))
        legs[leg] = {"top": top, "mid": mid, "joint": joint, "end": end, "sole": sole, "ground": planted_now}

    swing = math.sin(2 * math.pi * (phi - 0.35))
    nu = lerp(lerp(60.0, pitch_r + 30.0, e), 38.0 + 4.0 * swing, g) + 9.0 * toss - 0.5 * slope
    arch = lerp(lerp(11.0, 15.0, e), 7.0, g) + 3.0 * max(toss, 0.0)
    head = lerp(lerp(-57.0, -80.0, e), -30.0 + 3.0 * swing, g) - 16.0 * toss - 0.5 * slope

    lean = lerp(2.0 + 9.0 * e, 5.0 + 2.5 * math.sin(2 * math.pi * (phi - 0.2)), g) + lean
    return {"phi": phi, "g": g, "r": r, "wind": wind, "body": body, "legs": legs, "nu": nu, "arch": arch, "head": head,
            "lean": lean, "nod": nod, "stage": stage, "wave": wave}
