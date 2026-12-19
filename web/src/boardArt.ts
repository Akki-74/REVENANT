type Paint = string | CanvasGradient

/** One face of an exploded REVENANT board. All coordinates are in texture pixels. */
export function boardArt(layer: number): HTMLCanvasElement {
  const canvas = document.createElement('canvas')
  canvas.width = canvas.height = 1024
  const g = canvas.getContext('2d')!
  const board = ['WINDOWS', 'MEMORY', 'NETWORK', 'DISK'][layer]
  const ink = '#a6d6c9'
  const pitch = ['#72f3ce', '#86ded7', '#76dfeb', '#a1e9c7'][layer]

  function path(stroke: Paint, width: number, ...xy: number[]) {
    g.beginPath()
    g.moveTo(xy[0], xy[1])
    for (let i = 2; i < xy.length; i += 2) g.lineTo(xy[i], xy[i + 1])
    g.strokeStyle = stroke
    g.lineWidth = width
    g.stroke()
  }

  function dot(x: number, y: number, r: number, color: Paint) {
    g.fillStyle = color
    g.beginPath()
    g.arc(x, y, r, 0, Math.PI * 2)
    g.fill()
  }

  function via(x: number, y: number, radius = 6) {
    dot(x, y, radius + 2, '#031514')
    dot(x, y, radius, foil)
    dot(x, y, radius * .52, '#061816')
  }

  function label(text: string, x: number, y: number, size: number) {
    g.font = `600 ${size}px "IBM Plex Mono", monospace`
    g.fillStyle = ink
    g.textAlign = 'center'
    g.fillText(text, x, y)
  }

  const foil = g.createLinearGradient(0, 10, 0, 328)
  foil.addColorStop(0, '#68ae9e')
  foil.addColorStop(.32, '#c2f2df')
  foil.addColorStop(.65, '#588f88')
  foil.addColorStop(1, pitch)

  // Chamfered substrate with an exposed metal edge. Keep the middle 36% bare.
  const face = new Path2D('M62 0H962L1024 62V962L962 1024H62L0 962V62Z')
  g.clip(face)
  const mask = g.createRadialGradient(495, 530, 190, 495, 530, 680)
  mask.addColorStop(0, '#061b1d')
  mask.addColorStop(.5, '#082124')
  mask.addColorStop(1, '#103b3b')
  g.fillStyle = mask
  g.fillRect(0, 0, 1024, 1024)
  g.strokeStyle = '#021718'
  g.lineWidth = 20
  g.stroke(face)
  g.strokeStyle = '#699e94'
  g.lineWidth = 6
  g.stroke(face)
  g.lineJoin = 'round'

  // Each edge owns two mirrored fans. They stop short of the corner diagonal
  // so the radial routing never collides with tracks from an adjacent edge.
  for (let side = 0; side < 4; side++) {
    const bank = side + 4 * layer
    path('#49716c', 2, 14, 71, 71, 14, 953, 14)
    path('#456961', 2, 110, 110, 310, 310)
    path('#539986', 2, 113, 101, 306, 294)
    path('#539986', 2, 101, 113, 294, 306)
    via(78, 78, 23)
    g.strokeStyle = '#72a49b'
    g.lineWidth = 2
    g.beginPath()
    g.arc(78, 78, 31, Math.PI * .5, Math.PI * 2)
    g.stroke()
    for (let n = 0; n < 3; n++) via(283 + 12 * n, 283 + 12 * n, 4)

    for (let hand = 0; hand < 2; hand++) {
      g.save()
      if (hand) {
        g.translate(1024, 0)
        g.scale(-1, 1)
      }
      const variant = bank + hand * 3
      for (let i = 0; i < 13; i++) {
        const x = 344 + 13 * i
        let turn: number, end: number, y: number
        if (i < 6) {
          // Perimeter test points, staggered to distinguish neighbouring buses.
          turn = 294 - i * 6
          end = 140 + 22 * i
          y = 38 + 12 * ((i * 3 + variant) % 4)
        } else if (i < 11) {
          turn = 254 - (i - 6) * 7
          end = 298 + (i - 6) * 23
          y = 108
        } else {
          turn = 207 - (i - 11) * 14
          end = 446 + (i - 11) * 22
          y = i === 11 ? 115 : 131
        }
        const trace = [x, 313, x, turn, end, turn - (x - end), end, y]
        const lit = (i + variant) % 5 === 0
        path('#041816', 9, ...trace)
        path(lit ? pitch : i % 3 ? '#457e77' : foil, lit ? 5.5 : 3.5, ...trace)
        if (lit) path('#dffff1', 1.5, ...trace)
        g.fillStyle = foil
        g.fillRect(x - 4, 301, 8, 18)
        if (i < 6 || i > 10) via(end, y, lit ? 8 : 6)
      }

      // A low-contrast component silhouette and its two rows of tinned pads.
      g.strokeStyle = '#528e82'
      g.lineWidth = 2
      g.strokeRect(280, 36, 128, 87)
      g.fillStyle = '#051618'
      g.fillRect(287, 56, 114, 48)
      path('#335d59', 3, 288, 104, 288, 56, 401, 56)
      dot(299, 68, 4, '#7ca7a0')
      g.fillStyle = foil
      for (let pin = 0; pin < 5; pin++) {
        g.fillRect(293 + 23 * pin, 43, 10, 13)
        g.fillRect(293 + 23 * pin, 104, 10, 13)
      }
      // Edge contacts, registration dots and pin-one marker.
      for (let i = 0; i < 11; i++) g.fillRect(137 + 11 * i, 6, 6, 14)
      for (let i = 0; i < 6; i++) {
        dot(489, 123 + 13 * i, 2.6, '#448577')
        dot(502, 123 + 13 * i, 2.6, '#448577')
      }
      path(ink, 3, 330, 299, 330, 325, 361, 325)
      g.restore()
    }
    label(`U${10 + bank * 2}`, 344, 88, 18)
    label(`U${11 + bank * 2}`, 680, 88, 18)
    label(side % 2 ? `RVN-0${layer + 1}` : board, 512, 62, 27)
    label(`L0${layer + 1}  /  BUS ${'ABCD'[side]}`, 512, 88, 15)
    path('#5b9f92', 2, 428, 40, 428, 84, 442, 98, 582, 98, 596, 84, 596, 40)

    g.translate(1024, 0)
    g.rotate(Math.PI / 2)
  }
  return canvas
}
