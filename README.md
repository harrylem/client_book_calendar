# Client Book

A small calendar for clients and appointments: client numbers, notes, and bookings in time slots.

Open it at **https://harrylem.github.io/client_book_calendar/**

Everything is saved in the browser of the device that opens it. Nothing is stored in this repository. Use **Settings → Download backup** regularly.

## Phone reminders

**Settings → Phone reminders** turns on notifications for upcoming appointments, for every appointment or one at a time, at times you choose (for example 1 day and 1 hour before). On an iPhone they work in the app added to the Home Screen (iOS 16.4 or newer).

To deliver reminders while the app is closed, the time, client name and number of each upcoming reminder are sent to a small reminder service, kept until it is sent, then deleted. Phone numbers, emails and notes are never sent. The service is in `supabase/`: one edge function (`client-book-push`) that sends Web Push notifications, two tables, and a database job that runs every minute.
