/*
 * Line on top of one band of a stacked area chart.
 *
 * A band with nothing in it is as high as the band below: its line would be
 * drawn over the other one, and "errors: 0" would look like a peak of errors.
 * So a part of the line is drawn only where the band has a thickness (at one
 * end at least). The first band always has its line: it is the base of the chart.
 */
export function bandLine(tops: number[][], k: number, x: (i: number) => number, y: (v: number) => number): string {
  const thick = (i: number) => k === 0 || tops[i][k] > tops[i][k - 1]
  const at = (i: number) => `${x(i).toFixed(1)},${y(tops[i][k]).toFixed(1)}`
  let d = ""
  let pen = false
  for (let i = 1; i < tops.length; i++) {
    if (!thick(i - 1) && !thick(i)) {
      pen = false
      continue
    }
    d += `${pen ? "" : `M${at(i - 1)}`}L${at(i)}`
    pen = true
  }
  return d
}

/** Room at the left of a chart for the labels of its axis ("0,08 ms" is wider than "10 k"), for a text of 11 px. */
export const axisWidth = (labels: string[]) => Math.max(48, Math.ceil(Math.max(0, ...labels.map((l) => l.length)) * 6.5) + 12)
