// Initialize cart count
let cartCount = 0;

// Update the cart counter display
function updateCartCount() {
    const cartCounter = document.getElementById('cart-counter');
    if (cartCounter) {
        cartCounter.textContent = cartCount;
        cartCounter.style.display = cartCount > 0 ? 'block' : 'none';
    }
}

// Add item to cart
function addToCart(productName) {
    cartCount++;
    updateCartCount();
    
    // Show notification
    showNotification(`${productName} added to cart`);
    
    // Show increment animation in cart icon
    showCartIncrement();
}

// Show notification
function showNotification(message) {
    // Remove any existing notifications
    const existingNotifications = document.querySelectorAll('.cart-notification');
    existingNotifications.forEach(notification => notification.remove());
    
    // Create new notification
    const notification = document.createElement('div');
    notification.className = 'cart-notification';
    notification.textContent = message;
    document.body.appendChild(notification);
    
    // Remove notification after delay
    setTimeout(() => {
        notification.classList.add('fade-out');
        setTimeout(() => notification.remove(), 300);
    }, 2000);
}

// Show increment animation in cart
function showCartIncrement() {
    // Create increment badge
    const incrementBadge = document.createElement('div');
    incrementBadge.className = 'cart-increment';
    incrementBadge.textContent = '+1';
    
    // Append to cart
    const cart = document.getElementById('cart');
    if (cart) {
        cart.appendChild(incrementBadge);
        
        // Remove after animation completes
        setTimeout(() => {
            incrementBadge.classList.add('fade-out');
            setTimeout(() => {
                incrementBadge.remove();
            }, 300);
        }, 1500);
    }
}

// Initialize cart counter on page load
document.addEventListener('DOMContentLoaded', updateCartCount); 