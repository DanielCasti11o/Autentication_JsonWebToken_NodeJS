import express from 'express'
import jwt from 'jsonwebtoken'
import cookieParser from 'cookie-parser'
import { PORT, SECRET_JWT_KEY } from './config.js'
import { UserRepository } from './user-repository.js'

const app = express()

app.set('view engine', 'ejs')
app.use(express.json())
app.use(express.urlencoded({ extended: true }))
app.use(cookieParser())

app.use((req, res, next) => {
  const token = req.cookies.access_token
  req.session = { user: null }
  try {
    const data = jwt.verify(token, SECRET_JWT_KEY)
    req.session.user = data
  } catch {}
  next() // siguiente ruta
})

app.get('/', (req, res) => {
  res.render('example', { username: 'Dañ' })
})

app.get('/login', (req, res) => {
  res.send(`
    <h2>Iniciar Sesión</h2>
    <form action="/login" method="POST" style="display:flex; flex-direction:column; width:200px; gap:8px;">
      <input type="text" name="username" placeholder="Usuario" required />
      <input type="password" name="password" placeholder="Contraseña" required />
      <button type="submit">Entrar</button>
    </form>
  `)
})

app.post('/login', async (req, res) => {
  const { username, password } = req.body
  try {
    const user = await UserRepository.login({ username, password })
    const token = jwt.sign({ id: user.id, username: user.username },
      SECRET_JWT_KEY, { expiresIn: '1h' })
    res
      .cookie('access_token', token, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 1000 * 60 * 60 // 1 hour
      })
      .send({ user, token })
  } catch (error) {
    res.status(401).send({ error: error.message })
  }
})

app.post('/register', async (req, res) => {
  const { username, password } = req.body // ????
  console.log(username, password)

  try {
    const id = await UserRepository.create({ username, password })
    res.send({ id })
  } catch (error) {
    res.status(400).send({ error: error.message })
  }
})

app.post('/logout', (req, res) => {
  res
    .clearCookie('access_token')
    .json({ message: 'Logged out successfully' })
})

app.get('/protected', (req, res) => {
  const token = req.cookies.access_token
  if (!token) return res.status(403).send({ error: 'Access denied 1' })
  try {
    const data = jwt.verify(token, SECRET_JWT_KEY)
    res.render('protected', data)
  } catch (error) {
    res.status(401).send({ error: 'Access denied' })
  }
})

app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`)
})
