"""
Скрипт для взаимодействия с API VirusTotal.

Инструкция по запуску:
1. Установить зависимости: pip install requests python-dotenv
2. Создать файл .env и добавьте в него VT_API_KEY
3. Запустить скрипт: python hw13.py
"""

import json
import os
from pathlib import Path

import requests
from dotenv import load_dotenv


# Настройка путей для поиска .env файла
BASE_DIR = Path(__file__).resolve().parent.parent
ENV_PATH = BASE_DIR / '.env'
load_dotenv(dotenv_path=ENV_PATH)


def get_file_scan_status(file_hash: str):
    """
    Выполняет запрос к API для получения статуса сканирования файла.
    """
    # Авторизация по API-ключу из .env файла (с очисткой от невидимых символов)
    api_key = os.getenv('VT_API_KEY', '').strip()

    if not api_key:
        print("Ошибка: API-ключ не найден в .env")
        return

    # URL для получения информации о файле
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {
        "accept": "application/json",
        "x-apikey": api_key  # Передача ключа в заголовках
    }

    try:
        # Выполнение запроса
        response = requests.get(url, headers=headers, timeout=15)

        # Если ключ неверный или доступа нет, сработает исключение
        response.raise_for_status()

        # Получение JSON-ответа
        data = response.json()

        # Форматирование и вывод (в консоль кратко для быстрого резюме)
        print(f"--- Результаты сканирования для хеша: {file_hash} ---")

        attr = data.get('data', {}).get('attributes', {})
        stats = attr.get('last_analysis_stats', {})

        print("Статус: Анализ завершен")
        print(f"Обнаружено угроз: {stats.get('malicious')}")
        print(f"Подозрительных: {stats.get('suspicious')}")

        # Сохранение результата сканирования в файл (сырой полный ответ от VT)
        output_file = BASE_DIR / 'scripts' / 'file_status.json'
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=4, ensure_ascii=False)

        print(f"\n[+] Полный отчет сохранен в: {output_file}")

    except requests.exceptions.HTTPError as err:
        print(f"HTTP ошибка (возможно, неверный ключ или лимиты): {err}")
    except requests.exceptions.RequestException as e:
        print(f"Сетевая ошибка: {e}")


if __name__ == "__main__":
    # Пример хеша (SHA256 тестового антивирусного файла)
    SAMPLE_HASH = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    get_file_scan_status(SAMPLE_HASH)
