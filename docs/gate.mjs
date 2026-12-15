import { unlock, decrypt, validate } from './lock.mjs'

const form = document.querySelector('form')
const password = document.querySelector('#password')
const eye = document.querySelector('.eye')
const message = document.querySelector('#message')
const submit = form.querySelector('.submit')
const title = submit.querySelector('span')
const defaultTitle = title.textContent

function showPassword(visible) {
  password.type = visible ? 'text' : 'password'
  eye.setAttribute('aria-pressed', String(visible))
  eye.setAttribute('aria-label', visible ? 'Скрыть пароль' : 'Показать пароль')
}

function busy(state) {
  password.readOnly = submit.disabled = eye.disabled = Boolean(state)
  form.setAttribute('aria-busy', String(Boolean(state)))
  title.textContent = state || defaultTitle
}

function clearError() {
  form.classList.remove('error')
  password.removeAttribute('aria-invalid')
  message.textContent = ''
}

async function request(path) {
  const response = await fetch(path, { cache: 'no-store', credentials: 'omit', redirect: 'error' })
  if (!response.ok) throw Error('Cannot load release')
  return response
}

eye.addEventListener('click', () => showPassword(password.type === 'password'))
password.addEventListener('input', clearError)

form.addEventListener('submit', async event => {
  event.preventDefault()
  if (submit.disabled || !password.value) return
  showPassword(false)
  clearError()
  busy('Проверяем пароль…')
  let checking = false
  try {
    const release = validate(await (await request('./release.json')).json())
    checking = true
    const key = await unlock(password.value, release)
    checking = false
    password.value = ''
    busy('Загружаем редактор…')
    const data = await (await request('./editor.bin?v=' + release.sha256)).arrayBuffer()
    busy('Открываем карту…')
    const html = await decrypt(key, release, data)
    // Keep the game in this top-level document for touch, orientation and fullscreen.
    // The decrypted document is only used in this tab, never written to storage.
    document.open()
    document.write(html)
    document.close()
  } catch (error) {
    busy()
    if (checking && error.name === 'OperationError') {
      form.classList.add('error')
      password.setAttribute('aria-invalid', 'true')
      message.textContent = 'Неверный пароль. Попробуйте ещё раз.'
      password.value = ''
      password.focus()
    } else {
      message.textContent = 'Не удалось открыть редактор. Обновите страницу.'
    }
  }
})

const official = document.querySelector('#official')
const intro = document.querySelector('#intro')
const address = location.origin + location.pathname
if (window.top !== window || (address !== official.href && address !== official.href + 'index.html')) {
  form.remove()
  intro.textContent = 'Для входа откройте редактор на его официальной странице.'
  official.hidden = false
} else if (window.isSecureContext && crypto.subtle && 'DecompressionStream' in window) {
  intro.replaceChildren('Введите пароль, чтобы открыть карту', document.createElement('br'), ' и выбрать участок.')
  form.hidden = false
  busy()
} else {
  intro.textContent = 'Для запуска обновите браузер и откройте ссылку по HTTPS.'
}
