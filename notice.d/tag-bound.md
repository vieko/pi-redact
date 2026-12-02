- keep a placeholder whole when a value is cut inside it (#20; pairOut, cutTagLength):
  after `password: x` was hidden, `login --password <190 chars>x more` had the
  200-character bound of the pattern fall inside the placeholder that x
  became, and the text restored to the placeholder text; the cut part now
  stays in the text
