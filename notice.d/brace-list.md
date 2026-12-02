- hide `password: x` later in a brace map (#20; LIST_PASSWORD, MID_COMMENT_PASSWORD,
  listCodeValue): `{user: u, password: x}` and `{ user: u, password: x }`
  kept x on screen; in braces the value is judged as BRACE_PASSWORD judges
  the first key (CODE_NAME, a destructuring), a `;` list (a type) and a
  list outside braces keep the old rule
