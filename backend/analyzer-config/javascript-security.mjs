import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { parse } from 'espree'

// Analyze syntax only. No submitted module, configuration, or expression is evaluated.
const rules = {
  DOM_XSS: ['79', 'Browser input reaches an HTML sink', 'Use textContent for plain text or a context-appropriate HTML sanitizer.'],
  REFLECTED_XSS: ['79', 'Request data reaches an HTML response', 'Use an escaping template or return data with a fixed non-HTML content type.'],
  SQL: ['89', 'Dynamic SQL query', 'Bind data as parameters and allowlist identifiers.'],
  NOSQL: ['943', 'Untrusted data reaches a database filter', 'Build a schema-validated filter from expected scalar fields.'],
  COMMAND: ['78', 'Dynamic shell command', 'Use a fixed executable and validated arguments with shell interpretation disabled.'],
  PATH: ['22', 'Untrusted filesystem path', 'Use a server-owned identifier or verify canonical path containment.'],
  SSRF: ['918', 'Untrusted network destination', 'Validate protocol and hostname, restrict egress and disable or validate redirects.'],
  PROTOTYPE: ['1321', 'Untrusted object keys reach a dynamic write or merge', 'Allowlist keys and avoid merging untrusted objects into ordinary objects.'],
  DESERIALIZE: ['502', 'Unsafe deserializer receives external data', 'Use a data-only parser and validate the resulting schema.'],
  EVAL: ['95', 'External data reaches a code evaluator', 'Replace dynamic evaluation with a restricted parser or explicit dispatch.'],
  CREDENTIAL: ['798', 'Possible hardcoded credential', 'Load credentials at runtime and rotate any exposed value.'],
  EXPOSURE: ['532', 'Sensitive data reaches an output channel', 'Remove credentials from output and use non-sensitive event IDs.'],
  JWT: ['347', 'JWT authenticity may be unchecked', 'Verify the signature, permitted algorithms, issuer and audience before trusting claims.'],
  RANDOM: ['338', 'Non-cryptographic randomness in a security value', 'Use the platform cryptographic random generator.'],
  REDIRECT: ['601', 'Dynamic redirect destination', 'Use relative server-owned routes or an explicit origin allowlist.'],
  REDOS: ['1333', 'Nested repetition in a regular expression', 'Simplify the expression and bound input length.'],
  CORS: ['942', 'Permissive CORS with credentials', 'Allowlist trusted origins explicitly when credentials are enabled.'],
  HEADERS: ['693', 'Explicitly disabled security header', 'Enable the header or document an equivalent control at the edge.'],
  UPLOAD: ['434', 'File upload configuration lacks visible restrictions', 'Set file limits and validation, and store uploads outside executable paths.'],
  MODULE: ['829', 'Externally influenced module path', 'Resolve modules through a fixed allowlist.'],
  CLEARTEXT: ['319', 'HTTP client uses a cleartext destination', 'Use HTTPS for traffic that crosses a trust boundary.'],
}

const requestFields = /^(?:req|request)\.(?:body|query|params|headers|cookies)(?:\.|$)/
const browserFields = /^(?:(?:window|document|globalThis)\.)?location\.(?:href|hash|search)$/
const sensitive = name => /(?:password|passwd|api[_-]?(?:key|secret|token)|client[_-]?secret|access[_-]?token|secret[_-]?key|private[_-]?key)/i.test(name)
const nestedRepeat = pattern => /\([^()]*(?:[+*])[^()]*\)[+*]/.test(pattern.replace(/\\.|\[(?:\\.|[^\]])*\]/g, ''))
const fsCalls = /^(?:node:)?fs(?:\/promises|\.promises)?\.(?:readFile(?:Sync)?|writeFile(?:Sync)?|open(?:Sync)?|createReadStream|createWriteStream|unlink(?:Sync)?|rm(?:Sync)?)$/
const childCalls = /^(?:node:)?child_process\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)$/
const httpCalls = /^(?:fetch|globalThis\.fetch|axios(?:\.(?:get|post|request))?|(?:node:)?https?\.(?:request|get))$/
const literal = node => node?.type === 'Literal' && typeof node.value === 'string'
const option = (node, key) => node?.type === 'ObjectExpression'
  ? node.properties.find(item => item.type === 'Property' && !item.computed && (item.key.name ?? item.key.value) === key)?.value
  : undefined
const member = node => node?.type === 'MemberExpression' ? (node.computed ? node.property.value : node.property.name) : undefined
const location = node => node.loc.start

export function scan(source, suffix = '.js') {
  let ast
  try {
    ast = parse(source, { ecmaVersion: 'latest', loc: true, sourceType: suffix === '.cjs' ? 'commonjs' : 'module',
      ecmaFeatures: { jsx: suffix === '.jsx' } })
  } catch (error) {
    if (error instanceof SyntaxError) return { syntax_valid: false, findings: [], checks_run: [] }
    throw error
  }
  const findings = [], checks = new Set(), seen = new Set()
  const exported = new Set()
  for (const statement of ast.body) {
    if (statement.type === 'ExportNamedDeclaration') {
      if (statement.declaration?.id?.name) exported.add(statement.declaration.id.name)
      for (const binding of statement.specifiers) exported.add(binding.local?.name)
    }
    const assignment = statement.type === 'ExpressionStatement' && statement.expression
    if (assignment?.type === 'AssignmentExpression' && assignment.left.object?.name === 'module'
        && member(assignment.left) === 'exports' && assignment.right.type === 'ObjectExpression') {
      for (const property of assignment.right.properties) {
        if (property.value?.type === 'Identifier') exported.add(property.value.name)
      }
    }
  }
  let visited = 0, limited = false
  function name(node, scope) {
    if (node?.type === 'Identifier') return scope.get(node.name)?.name ?? node.name
    if (node?.type === 'MemberExpression') {
      const owner = name(node.object, scope), key = member(node)
      return owner && key != null ? owner + '.' + key : ''
    }
    return ''
  }
  function value(node, scope, level = 0) {
    if (!node || level > 24) return {}
    const read = child => value(child, scope, level + 1)
    const qualified = name(node, scope)
    if (requestFields.test(qualified)) return { origin: node, originKind: 'request', proven: false }
    let root = node
    while (root?.type === 'MemberExpression') root = root.object
    if (browserFields.test(qualified) && root?.type === 'Identifier' && !scope.has(root.name)) {
      return { origin: node, originKind: 'browser', proven: true }
    }
    switch (node.type) {
      case 'Identifier': return scope.get(node.name) ?? {}
      case 'MemberExpression': return read(node.object)
      case 'ChainExpression': return read(node.expression)
      case 'BinaryExpression': return node.operator === '+' ? merge([read(node.left), read(node.right)]) : {}
      case 'ConditionalExpression': return merge([read(node.consequent), read(node.alternate)])
      case 'LogicalExpression': return merge([read(node.left), read(node.right)])
      case 'TemplateLiteral': return merge(node.expressions.map(read))
      case 'ObjectExpression': {
        const flow = merge(node.properties.map(property => read(property.value ?? property.argument)))
        return node.properties.some(property => property.type === 'Property' && !property.computed
          && sensitive(property.key.name ?? property.key.value)) ? { ...flow, secret: true } : flow
      }
      case 'ArrayExpression': return merge(node.elements.map(read))
      case 'CallExpression':
      case 'NewExpression': {
        const callee = name(node.callee, scope)
        const first = node.arguments[0]
        if (callee === 'require' && literal(first)) return { name: first.value.replace(/^node:/, '') }
        if (callee === 'Math.random') return { weak: true }
        if (callee === 'RegExp' && literal(first)) return { regex: first.value }
        if (callee === 'Object.create' && first?.type === 'Literal' && first.value === null) return { nullObject: true }
        if (callee === 'Set' && first?.type === 'ArrayExpression' && first.elements.length
            && first.elements.every(item => literal(item) && /^[\w.-]+$/.test(item.value))) return { hostnameSet: node }
        if (callee === 'URL') return { ...read(first), url: node }
        if (['URLSearchParams', 'String', 'decodeURIComponent'].includes(callee)
            || /(?:^|\.)path\.(?:resolve|join)$/.test(callee)) {
          return merge(node.arguments.map(read))
        }
        if (['get', 'trim', 'toString', 'slice', 'substring', 'toLowerCase', 'toUpperCase'].includes(member(node.callee))) {
          return read(node.callee.object)
        }
        return {}
      }
      default: return node.regex ? { regex: node.regex.pattern } : {}
    }
  }
  function merge(values) {
    return values.find(item => item.origin && item.proven) ?? values.find(item => item.origin) ??
      values.find(item => item.secret) ?? values.find(item => item.weak) ?? {}
  }
  function emit(key, node, flow, severity = 'high') {
    const point = location(node), token = key + ':' + point.line + ':' + point.column
    if (seen.has(token)) return
    if (findings.length >= 150) { limited = true; return }
    seen.add(token)
    const [cwe, title, remediation] = rules[key]
    const status = flow?.origin ? (flow.proven ? 'traced' : 'potential') : 'pattern'
    findings.push({
      id: randomUUID(), source: 'static_analysis', tool: 'js-security', rule_id: 'JS-' + key.replaceAll('_', '-'),
      category: 'security', severity, title, description: title + ' in the visible source.',
      confidence: status === 'traced' ? .86 : status === 'potential' ? .66 : .55,
      line_start: point.line, line_end: point.line, column: point.column + 1,
      security: { status, cwe: 'CWE-' + cwe, remediation,
        preconditions: 'Execution and application controls outside this file require review.',
        confidence_basis: status === 'traced' ? 'A recognized browser source reaches this sink in local syntax.'
          : status === 'potential' ? 'A recognized input can reach this sink. Its execution and external controls require review.'
            : 'A configuration or syntax pattern matched. Its runtime security impact depends on context.',
        steps: flow?.origin ? [
          { line: location(flow.origin).line, kind: 'source', label: 'Recognized external input' },
          ...(flow.assigned ? [{ line: location(flow.assigned).line, kind: 'propagation', label: 'Assigned local value' }] : []),
          { line: point.line, kind: 'sink', label: title },
        ] : [],
      },
    })
  }
  function calls(node, scope) {
    checks.add('JS-BROWSER-AND-NODE-SINKS')
    checks.add('JS-CONFIGURATION-PATTERNS')
    const callee = name(node.callee, scope), method = member(node.callee)
    const [arg, second, third] = node.arguments
    const flow = value(arg, scope), secondFlow = value(second, scope)
    const collection = value(node.callee?.object, scope).hostnameSet
    if (collection && ['add', 'clear', 'delete'].includes(method)) {
      for (const [key, current] of scope) {
        if (current.hostnameSet === collection || current.allowedHosts === collection) {
          scope.set(key, { ...current, hostnameSet: undefined, validated: false })
        }
      }
    }
    if (flow.origin) {
      if (['eval', 'window.eval', 'globalThis.eval'].includes(callee)) emit('EVAL', node, flow)
      if (['document.write', 'document.writeln'].includes(callee)) emit('DOM_XSS', node, flow)
      if (/^(?:res|response)\.(?:send|end)$/.test(callee)) emit('REFLECTED_XSS', node, flow)
      if (/^(?:res|response)\.redirect$/.test(callee)) emit('REDIRECT', node, flow, 'medium')
      if (/^(?:window\.)?location\.(?:assign|replace)$/.test(callee)) emit('REDIRECT', node, flow, 'medium')
      if (/^(?:db|pool|client|connection)\.(?:query|execute)$/.test(callee)) emit('SQL', node, flow)
      if (['find', 'findOne', 'updateOne', 'deleteOne'].includes(method)) emit('NOSQL', node, flow)
      if (childCalls.test(callee) && /\.exec(?:Sync)?$/.test(callee)) emit('COMMAND', node, flow)
      if (fsCalls.test(callee)) emit('PATH', node, flow, 'medium')
      if (httpCalls.test(callee) && ['request', 'parameter'].includes(flow.originKind) && !(
        ['fetch', 'globalThis.fetch'].includes(callee) && flow.url && flow.validated
        && (arg?.type === 'Identifier' || member(arg) === 'href')
        && ['error', 'manual'].includes(option(second, 'redirect')?.value)
      )) emit('SSRF', node, flow, 'medium')
      if (/^(?:node-serialize\.unserialize|serialize\.unserialize|v8\.deserialize)$/.test(callee)) emit('DESERIALIZE', node, flow)
      if (callee === 'require' || node.type === 'ImportExpression') emit('MODULE', node, flow)
    }
    if (childCalls.test(callee) && option(third ?? second, 'shell')?.value === true) {
      const shellFlow = merge([flow, secondFlow])
      if (shellFlow.origin) emit('COMMAND', node, shellFlow)
    }
    if (['Function', 'window.Function', 'globalThis.Function'].includes(callee)) {
      const code = merge(node.arguments.map(item => value(item, scope)))
      if (code.origin) emit('EVAL', node, code)
    }
    if (httpCalls.test(callee) && literal(arg) && /^http:\/\//i.test(arg.value)) emit('CLEARTEXT', node, null, 'medium')
    if (method === 'insertAdjacentHTML' && secondFlow.origin) emit('DOM_XSS', node, secondFlow)
    if (['Object.assign', 'lodash.merge', 'lodash.defaultsDeep'].includes(callee) && secondFlow.origin) emit('PROTOTYPE', node, secondFlow)
    if (/^(?:jwt|jsonwebtoken)\.decode$/.test(callee) && flow.origin) emit('JWT', node, flow)
    if (/^(?:jwt|jsonwebtoken)\.verify$/.test(callee) &&
        option(third, 'algorithms')?.elements?.some(item => item.value === 'none')) emit('JWT', node)
    if (callee === 'cors' && [true, '*'].includes(option(arg, 'origin')?.value) &&
        option(arg, 'credentials')?.value === true) emit('CORS', node, null, 'medium')
    if (callee === 'helmet' && ['contentSecurityPolicy', 'strictTransportSecurity', 'xContentTypeOptions']
      .some(key => option(arg, key)?.value === false)) emit('HEADERS', node, null, 'low')
    if (callee === 'multer' && (!option(arg, 'limits') || !option(arg, 'fileFilter'))) emit('UPLOAD', node, null, 'medium')
    if (/^(?:console|log|logger)\.(?:log|info|warn|error|debug)$|^(?:res|response)\.(?:send|json|end)$/.test(callee)
        && node.arguments.some(item => value(item, scope).secret || sensitive(name(item, scope)))) emit('EXPOSURE', node, null, 'medium')
    const rx = value(node.callee?.object, scope).regex
    if ((['test', 'exec'].includes(method) && flow.origin && rx && nestedRepeat(rx)) ||
        (['match', 'matchAll', 'search'].includes(method) && value(node.callee.object, scope).origin
          && flow.regex && nestedRepeat(flow.regex))) emit('REDOS', node, null, 'medium')
  }
  function validateHostGate(node, scope) {
    if (node.alternate || node.test.type !== 'LogicalExpression' || node.test.operator !== '||') return
    const first = node.consequent.type === 'BlockStatement' ? node.consequent.body[0] : node.consequent
    if (!first || !['ThrowStatement', 'ReturnStatement'].includes(first.type)) return
    const { left: protocol, right: rejectedHost } = node.test
    const target = protocol.left?.object
    const includes = rejectedHost.argument
    if (target?.type !== 'Identifier' || !scope.get(target.name)?.url || protocol.operator !== '!==' ||
        member(protocol.left) !== 'protocol' || protocol.right.value !== 'https:' ||
        rejectedHost.operator !== '!' || includes?.type !== 'CallExpression' || member(includes.callee) !== 'has' ||
        !value(includes.callee.object, scope).hostnameSet || includes.arguments[0]?.object?.name !== target.name ||
        member(includes.arguments[0]) !== 'hostname') return
    scope.set(target.name, { ...scope.get(target.name), validated: true,
      allowedHosts: value(includes.callee.object, scope).hostnameSet })
  }
  function rejectsPrototypeKeys(statement, key) {
    if (!key || statement?.type !== 'IfStatement' || statement.alternate) return false
    const exit = statement.consequent.type === 'BlockStatement' && statement.consequent.body.length === 1
      ? statement.consequent.body[0] : statement.consequent
    if (exit.type !== 'ContinueStatement' || exit.label) return false
    function checks(node) {
      if (node.type === 'LogicalExpression' && node.operator === '||') return [...checks(node.left), ...checks(node.right)]
      if (node.type === 'BinaryExpression' && node.operator === '===' && node.left.name === key
          && literal(node.right)) return [node.right.value]
      return []
    }
    return ['__proto__', 'constructor', 'prototype'].every(name => checks(statement.test).includes(name))
  }
  function walk(node, scope, depth = 0, blockScope = true) {
    if (!node?.type) return
    if (limited || ++visited > 60_000 || depth > 130) { limited = true; return }
    const next = /^Function|FunctionExpression$/.test(node.type) || (blockScope && node.type === 'BlockStatement')
      ? new Map(scope) : scope
    if (node.type.endsWith('FunctionExpression') || node.type === 'FunctionDeclaration') {
      for (const parameter of node.params) {
        if (parameter.type === 'Identifier') next.set(parameter.name, {
          name: parameter.name,
          ...(exported.has(node.id?.name) ? { origin: parameter, originKind: 'parameter', proven: false } : {}),
        })
      }
      next.set('#function', { name: node.id?.name ?? '' })
    }
    if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier') {
      checks.add('JS-LOCAL-ASSIGNMENTS')
      const flow = value(node.init, scope)
      const secret = sensitive(node.id.name)
      if (secret && literal(node.init) && !/^(?:|redacted|placeholder)$/i.test(node.init.value)) emit('CREDENTIAL', node.init)
      if (/token|nonce|secret/i.test(node.id.name) && flow.weak) emit('RANDOM', node.init, null, 'medium')
      scope.set(node.id.name, { ...flow, assigned: node, secret: secret || flow.secret })
    } else if (node.type === 'VariableDeclarator' && node.id.type === 'ObjectPattern') {
      const flow = value(node.init, scope)
      for (const property of node.id.properties) {
        if (property.value?.type === 'Identifier') {
          const name = flow.name && (property.key.name ?? property.key.value)
          scope.set(property.value.name, { ...flow, name: name ? flow.name + '.' + name : undefined, assigned: node })
        }
      }
    } else if (node.type === 'ImportDeclaration') {
      for (const specifier of node.specifiers) {
        const moduleName = node.source.value.replace(/^node:/, '')
        scope.set(specifier.local.name, { name: specifier.imported ? moduleName + '.' + specifier.imported.name : moduleName })
      }
    } else if (node.type === 'Property' && !node.computed && sensitive(node.key.name ?? node.key.value) &&
        literal(node.value) && !/^(?:|redacted|placeholder)$/i.test(node.value.value)) {
      emit('CREDENTIAL', node.value)
    } else if (node.type === 'AssignmentExpression') {
      const flow = value(node.right, scope), key = member(node.left)
      const target = name(node.left, scope)
      if (flow.origin && ['innerHTML', 'outerHTML'].includes(key)) emit('DOM_XSS', node, flow)
      if (flow.origin && browserFields.test(target) && key === 'href') emit('REDIRECT', node, flow, 'medium')
      if (node.left.type === 'MemberExpression' && node.left.computed && value(node.left.property, scope).origin
          && !value(node.left.property, scope).prototypeKeysChecked
          && !value(node.left.object, scope).nullObject) {
        emit('PROTOTYPE', node, value(node.left.property, scope))
      }
      if (node.left.type === 'Identifier') scope.set(node.left.name, { ...flow, assigned: node })
      const targetUrl = value(node.left.object, scope).url
      if (targetUrl) {
        for (const [key, current] of scope) {
          if (current.url === targetUrl) scope.set(key, { ...current, validated: false })
        }
      }
    } else if (node.type === 'ForOfStatement' && node.right.type === 'CallExpression'
        && ['Object.keys', 'Object.entries'].includes(name(node.right.callee, scope))) {
      const source = value(node.right.arguments[0], scope)
      const binding = node.left.declarations?.[0]?.id
      const key = binding?.type === 'Identifier' ? binding.name : binding?.elements?.[0]?.name
      walk(node.right, scope, depth + 1)
      const body = new Map(scope)
      if (key && source.origin) body.set(key, { ...source, name: key, assigned: binding,
        prototypeKeysChecked: rejectsPrototypeKeys(node.body.body?.[0], key) })
      walk(node.body, body, depth + 1, false)
      return
    } else if (node.type === 'IfStatement') {
      walk(node.test, scope, depth + 1)
      const left = new Map(scope), right = new Map(scope)
      walk(node.consequent, left, depth + 1, false)
      walk(node.alternate, right, depth + 1, false)
      for (const key of scope.keys()) {
        if (left.get(key) !== right.get(key)) {
          scope.set(key, { ...merge([left.get(key), right.get(key)]), proven: false, validated: false })
        }
      }
      validateHostGate(node, scope)
      return
    }
    else if (node.type === 'ReturnStatement' && /token|nonce|reset|session/i.test(scope.get('#function')?.name ?? '')
        && value(node.argument, scope).weak) emit('RANDOM', node, null, 'medium')
    else if (node.type === 'CallExpression' || node.type === 'NewExpression') calls(node, scope)
    else if (node.type === 'ImportExpression' && value(node.source, scope).origin) emit('MODULE', node, value(node.source, scope))
    else if (node.type === 'JSXAttribute' && node.name.name === 'dangerouslySetInnerHTML') {
      const flow = value(node.value?.expression, scope)
      if (flow.origin) emit('DOM_XSS', node, flow)
    }
    for (const item of Object.values(node)) {
      if (Array.isArray(item)) for (const child of item) walk(child, next, depth + 1)
      else if (item?.type) walk(item, next, depth + 1)
    }
  }
  walk(ast, new Map())
  return { syntax_valid: true, findings, checks_run: [...checks].sort(), limited }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const filename = process.argv[2]
  process.stdout.write(JSON.stringify(scan(readFileSync(filename, 'utf8'), filename.slice(filename.lastIndexOf('.')))))
}
